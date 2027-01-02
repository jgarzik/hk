//! eBPF interpreter (RFC 9669, the BPF instruction set)
//!
//! A register holds a 64-bit value and, when it is a pointer, the
//! memory region it points into: the read-only context or the 512-byte
//! stack. A pointer's value is its offset inside its region, never a
//! kernel address, so a program can neither forge a pointer nor learn
//! one. Every load and store is bounds-checked against its region, so a
//! verifier bug gives a wrong result or a fault, never a kernel memory
//! access. Pointer + scalar keeps the region; any other operation on a
//! pointer gives a plain scalar. An 8-byte aligned stack slot that holds
//! a spilled pointer remembers its region until it is overwritten.
//!
//! The verifier proves termination; `MAX_STEPS` is only a backstop.
//!
//! Semantics follow RFC 9669: 32-bit ALU results are zero-extended,
//! 32-bit jumps compare the low halves, shift counts are masked to the
//! operand width, unsigned division by zero gives 0, modulo by zero
//! leaves the dividend, signed forms (offset 1) and sign-extending
//! moves and loads, byte swaps, and the atomic operations on the stack.
//! No locks: all state is on the caller's stack.

use alloc::sync::Arc;

use super::insn::*;
use super::map::{BPF_MAX_KEY_SIZE, BpfMap, BpfMapOps, SlotAtomic};
use crate::net::core::skb_data::View;
use crate::util::error::KernelError;

/// Synthetic non-zero base offset for `CONST_PTR_TO_MAP` pointers.
const MAP_PTR_BASE: u64 = 0x1000_0000;
/// Synthetic non-zero base offset for `PTR_TO_MAP_VALUE` pointers so non-null
/// checks (`if r0 == 0` / `if r0 != 0`) distinguish valid map values from NULL.
const MAP_VAL_BASE: u64 = 0x2000_0000;

/// Instructions one run may execute before it is stopped
const MAX_STEPS: u64 = 1 << 20;

/// Why a run stopped without reaching EXIT
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// An instruction the interpreter does not know
    BadInsn,
    /// A load or store outside its region, or through a non-pointer
    Mem,
    /// A helper the program may not call, or one that failed
    Call,
    /// More than `MAX_STEPS` instructions
    Budget,
}

/// What a program runs against
pub trait Env {
    /// The context R1 points to at entry (read-only by default)
    fn ctx(&self) -> &[u8];
    /// Write `src` to context at byte offset `off` (e.g. `__sk_buff.cb`);
    /// returns `false` if read-only or out of bounds.
    fn ctx_write(&mut self, _off: usize, _src: &[u8]) -> bool {
        false
    }
    /// The packet for `bpf_skb_load_bytes` (`None` if unavailable).
    fn skb_data(&self) -> Option<View<'_>> {
        None
    }
    /// Maps referenced by the program (`BPF_PSEUDO_MAP_FD` / `BPF_PSEUDO_MAP_VALUE`).
    fn maps(&self) -> &[Arc<BpfMap>] {
        &[]
    }
    /// Helper `id` with R1..R5; None if the program may not call it
    fn call(&mut self, id: i32, args: [u64; 5]) -> Option<u64> {
        let _ = (id, args);
        None
    }
}

/// Where a pointer points
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Region {
    /// Not a pointer
    None,
    Ctx,
    Stack,
    /// Constant map reference (`used_maps[idx]`)
    MapPtr(u16),
    /// Pointer into preallocated element `slot` of `used_maps[map]`
    MapVal {
        map: u16,
        slot: u32,
    },
}

/// One register: its value and, if a pointer, its region
#[derive(Clone, Copy, Debug)]
struct Reg {
    v: u64,
    r: Region,
}

impl Reg {
    const fn scalar(v: u64) -> Self {
        Self { v, r: Region::None }
    }
}

/// Byte size of an access of size field `size`
pub(super) fn size_bytes(code: u8) -> usize {
    match bpf_size(code) {
        BPF_B => 1,
        BPF_H => 2,
        BPF_W => 4,
        _ => 8,
    }
}

/// Mode of a sign-extending load (RFC 9669 MEMSX)
pub const BPF_MEMSX: u8 = 0x80;

/// Atomic operation codes (in `imm` of STX | ATOMIC)
pub const BPF_FETCH: i32 = 0x01;
pub const BPF_XCHG: i32 = 0xe0 | BPF_FETCH;
pub const BPF_CMPXCHG: i32 = 0xf0 | BPF_FETCH;

/// The result of a 64-bit ALU operation `op` (offset `off` selects the
/// signed forms of DIV/MOD and the widths of MOVSX), or None if unknown
pub(super) fn alu64(op: u8, off: i16, dst: u64, src: u64) -> Option<u64> {
    let signed = off == 1;
    Some(match op {
        BPF_ADD => dst.wrapping_add(src),
        BPF_SUB => dst.wrapping_sub(src),
        BPF_MUL => dst.wrapping_mul(src),
        BPF_DIV if src == 0 => 0,
        BPF_DIV if signed => (dst as i64).wrapping_div(src as i64) as u64,
        BPF_DIV => dst / src,
        BPF_MOD if src == 0 => dst,
        BPF_MOD if signed => (dst as i64).wrapping_rem(src as i64) as u64,
        BPF_MOD => dst % src,
        BPF_OR => dst | src,
        BPF_AND => dst & src,
        BPF_XOR => dst ^ src,
        BPF_LSH => dst << (src & 63),
        BPF_RSH => dst >> (src & 63),
        BPF_ARSH => ((dst as i64) >> (src & 63)) as u64,
        BPF_NEG => dst.wrapping_neg(),
        BPF_MOV => match off {
            0 => src,
            8 => i64::from(src as i8) as u64,
            16 => i64::from(src as i16) as u64,
            32 => i64::from(src as i32) as u64,
            _ => return None,
        },
        _ => return None,
    })
}

/// The result of a 32-bit ALU operation, zero-extended
pub(super) fn alu32(op: u8, off: i16, dst: u64, src: u64) -> Option<u64> {
    let (d, s) = (dst as u32, src as u32);
    let signed = off == 1;
    let v = match op {
        BPF_ADD => d.wrapping_add(s),
        BPF_SUB => d.wrapping_sub(s),
        BPF_MUL => d.wrapping_mul(s),
        BPF_DIV if s == 0 => 0,
        BPF_DIV if signed => (d as i32).wrapping_div(s as i32) as u32,
        BPF_DIV => d / s,
        BPF_MOD if s == 0 => d,
        BPF_MOD if signed => (d as i32).wrapping_rem(s as i32) as u32,
        BPF_MOD => d % s,
        BPF_OR => d | s,
        BPF_AND => d & s,
        BPF_XOR => d ^ s,
        BPF_LSH => d << (s & 31),
        BPF_RSH => d >> (s & 31),
        BPF_ARSH => ((d as i32) >> (s & 31)) as u32,
        BPF_NEG => d.wrapping_neg(),
        BPF_MOV => match off {
            0 => s,
            8 => i32::from(s as i8) as u32,
            16 => i32::from(s as i16) as u32,
            _ => return None,
        },
        _ => return None,
    };
    Some(u64::from(v))
}

/// Byte-order conversion (class ALU: `to_be` per the source bit; class
/// ALU64: an unconditional swap), truncated to `bits`
pub(super) fn endian(v: u64, bits: i32, swap: bool) -> Option<u64> {
    Some(match (bits, swap) {
        (16, false) => u64::from(v as u16),
        (16, true) => u64::from((v as u16).swap_bytes()),
        (32, false) => u64::from(v as u32),
        (32, true) => u64::from((v as u32).swap_bytes()),
        (64, false) => v,
        (64, true) => v.swap_bytes(),
        _ => return None,
    })
}

/// Whether ALU instruction `code` with `imm` swaps bytes on this host
pub(super) fn end_swaps(code: u8) -> bool {
    let to_be = bpf_src(code) == BPF_X;
    bpf_class(code) == BPF_ALU64 || to_be == cfg!(target_endian = "little")
}

/// Whether conditional jump `op` is taken; `w32` compares low halves
pub(super) fn cond(op: u8, w32: bool, a: u64, b: u64) -> Option<bool> {
    let (a, b, sa, sb) = if w32 {
        let (a, b) = (a as u32, b as u32);
        (
            u64::from(a),
            u64::from(b),
            i64::from(a as i32),
            i64::from(b as i32),
        )
    } else {
        (a, b, a as i64, b as i64)
    };
    Some(match op {
        BPF_JEQ => a == b,
        BPF_JNE => a != b,
        BPF_JGT => a > b,
        BPF_JGE => a >= b,
        BPF_JLT => a < b,
        BPF_JLE => a <= b,
        BPF_JSET => a & b != 0,
        BPF_JSGT => sa > sb,
        BPF_JSGE => sa >= sb,
        BPF_JSLT => sa < sb,
        BPF_JSLE => sa <= sb,
        _ => return None,
    })
}

/// One run's machine state
struct Vm<'a, E: Env> {
    env: &'a mut E,
    regs: [Reg; MAX_BPF_REG],
    stack: [u8; BPF_STACK_SIZE],
    /// The region of the pointer spilled to each 8-byte stack slot
    spill: [Region; BPF_STACK_SIZE / 8],
}

impl<E: Env> Vm<'_, E> {
    /// Bounds-checked and Spectre-v1-clamped map table lookup.
    #[inline]
    fn map_at(&self, idx: u16) -> Option<&Arc<BpfMap>> {
        let maps = self.env.maps();
        let i = idx as usize;
        if i >= maps.len() {
            return None;
        }
        Some(&maps[crate::util::array_index_nospec(i, maps.len())])
    }

    /// Offset in `r`'s region of `[r + off, + size)`, if inside it
    /// (Spectre v1 clamped via `array_index_nospec`).
    fn place(&self, r: Reg, off: i16, size: usize, write: bool) -> Result<usize, Fault> {
        let addr = r.v.wrapping_add(i64::from(off) as u64);
        match r.r {
            Region::Ctx => {
                let len = self.env.ctx().len();
                if (write && len == 0) || size > len || addr > (len - size) as u64 {
                    return Err(Fault::Mem);
                }
                Ok(crate::util::array_index_nospec(
                    addr as usize,
                    len - size + 1,
                ))
            }
            Region::Stack => {
                if size > BPF_STACK_SIZE || addr > (BPF_STACK_SIZE - size) as u64 {
                    return Err(Fault::Mem);
                }
                Ok(crate::util::array_index_nospec(
                    addr as usize,
                    BPF_STACK_SIZE - size + 1,
                ))
            }
            Region::MapVal { map, .. } => {
                let rel = addr.checked_sub(MAP_VAL_BASE).ok_or(Fault::Mem)?;
                let m = self.map_at(map).ok_or(Fault::Mem)?;
                let vlen = m.value_size() as usize;
                if size > vlen || rel > (vlen - size) as u64 {
                    return Err(Fault::Mem);
                }
                Ok(crate::util::array_index_nospec(
                    rel as usize,
                    vlen - size + 1,
                ))
            }
            Region::None | Region::MapPtr(_) => Err(Fault::Mem),
        }
    }

    fn read(&self, r: Reg, off: i16, size: usize) -> Result<Reg, Fault> {
        let at = self.place(r, off, size, false)?;
        let mut b = [0u8; 8];
        match r.r {
            Region::Ctx => b[..size].copy_from_slice(&self.env.ctx()[at..at + size]),
            Region::Stack => b[..size].copy_from_slice(&self.stack[at..at + size]),
            Region::MapVal { map, slot } => {
                let m = self.map_at(map).ok_or(Fault::Mem)?;
                if !m.read_slot(slot, at, &mut b[..size]) {
                    return Err(Fault::Mem);
                }
            }
            Region::None | Region::MapPtr(_) => return Err(Fault::Mem),
        }
        let v = match size {
            1 => u64::from(b[0]),
            2 => u64::from(u16::from_ne_bytes([b[0], b[1]])),
            4 => u64::from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]])),
            _ => u64::from_ne_bytes(b),
        };
        let mut reg = Reg::scalar(v);
        if r.r == Region::Stack && size == 8 && at.is_multiple_of(8) {
            reg.r = self.spill[at / 8];
        }
        Ok(reg)
    }

    fn write(&mut self, r: Reg, off: i16, size: usize, v: Reg) -> Result<(), Fault> {
        let at = self.place(r, off, size, true)?;
        let b = v.v.to_ne_bytes();
        match r.r {
            Region::Stack => {
                self.stack[at..at + size].copy_from_slice(&b[..size]);
                // A store covers at most two slots; any store ends a spill there
                self.spill[at / 8] = Region::None;
                self.spill[(at + size - 1) / 8] = Region::None;
                if size == 8 && at.is_multiple_of(8) {
                    self.spill[at / 8] = v.r;
                }
                Ok(())
            }
            Region::Ctx => {
                if !self.env.ctx_write(at, &b[..size]) {
                    return Err(Fault::Mem);
                }
                Ok(())
            }
            Region::MapVal { map, slot } => {
                let m = self.map_at(map).ok_or(Fault::Mem)?;
                if !m.write_slot(slot, at, &b[..size]) {
                    return Err(Fault::Mem);
                }
                Ok(())
            }
            Region::None | Region::MapPtr(_) => Err(Fault::Mem),
        }
    }

    /// Copy `out.len()` bytes out of a stack or map-value pointer into `out`.
    fn read_region_bytes(&self, r: Reg, out: &mut [u8]) -> Result<(), Fault> {
        let at = self.place(r, 0, out.len(), false)?;
        match r.r {
            Region::Stack => {
                out.copy_from_slice(&self.stack[at..at + out.len()]);
                Ok(())
            }
            Region::MapVal { map, slot } => {
                let m = self.map_at(map).ok_or(Fault::Mem)?;
                if !m.read_slot(slot, at, out) {
                    return Err(Fault::Mem);
                }
                Ok(())
            }
            _ => Err(Fault::Mem),
        }
    }

    /// Zero `len` bytes at a stack or map-value pointer without allocating.
    fn zero_region_bytes(&mut self, r: Reg, len: usize) -> Result<(), Fault> {
        if len == 0 {
            return Ok(());
        }
        let at = self.place(r, 0, len, true)?;
        match r.r {
            Region::Stack => {
                self.stack[at..at + len].fill(0);
                self.spill[(at / 8)..=((at + len - 1) / 8)].fill(Region::None);
                Ok(())
            }
            Region::MapVal { map, slot } => {
                let m = self.map_at(map).ok_or(Fault::Mem)?;
                let zeros = [0u8; 256];
                let mut done = 0;
                while done < len {
                    let n = (len - done).min(zeros.len());
                    if !m.write_slot(slot, at + done, &zeros[..n]) {
                        return Err(Fault::Mem);
                    }
                    done += n;
                }
                Ok(())
            }
            _ => Err(Fault::Mem),
        }
    }

    fn alu(&mut self, insn: &BpfInsn, d: usize, s: usize) -> Result<(), Fault> {
        let code = insn.code;
        let w64 = bpf_class(code) == BPF_ALU64;
        let op = bpf_op(code);
        let dst = self.regs[d];
        if op == BPF_END {
            let swap = end_swaps(code);
            let v = endian(dst.v, insn.imm, swap).ok_or(Fault::BadInsn)?;
            self.regs[d] = Reg::scalar(v);
            return Ok(());
        }
        let src = if bpf_src(code) == BPF_X {
            self.regs[s]
        } else if w64 {
            Reg::scalar(i64::from(insn.imm) as u64)
        } else {
            Reg::scalar(u64::from(insn.imm as u32))
        };
        let v = if w64 {
            alu64(op, insn.off, dst.v, src.v)
        } else {
            alu32(op, insn.off, dst.v, src.v)
        }
        .ok_or(Fault::BadInsn)?;
        // Pointer arithmetic keeps the region (except MapPtr, which only moves);
        // anything else is a scalar
        let r = match (w64, op, dst.r, src.r) {
            (true, BPF_MOV, _, r) if insn.off == 0 => r,
            (true, BPF_ADD, r, Region::None) | (true, BPF_ADD, Region::None, r)
                if !matches!(r, Region::MapPtr(_)) =>
            {
                r
            }
            (true, BPF_SUB, r, Region::None) if !matches!(r, Region::MapPtr(_)) => r,
            _ => Region::None,
        };
        self.regs[d] = Reg { v, r };
        Ok(())
    }

    fn atomic(&mut self, insn: &BpfInsn, d: usize, s: usize) -> Result<(), Fault> {
        let size = size_bytes(insn.code);
        if size < 4 {
            return Err(Fault::BadInsn);
        }
        let (base, src) = (self.regs[d], self.regs[s]);
        if let Region::MapVal { map, slot } = base.r {
            let at = self.place(base, insn.off, size, true)?;
            let op = match insn.imm {
                BPF_XCHG => SlotAtomic::Xchg(src.v),
                BPF_CMPXCHG => SlotAtomic::Cmpxchg {
                    expected: self.regs[BPF_REG_0 as usize].v,
                    desired: src.v,
                },
                imm => match (imm & !BPF_FETCH) as u8 {
                    BPF_ADD => SlotAtomic::Add(src.v),
                    BPF_OR => SlotAtomic::Or(src.v),
                    BPF_AND => SlotAtomic::And(src.v),
                    BPF_XOR => SlotAtomic::Xor(src.v),
                    _ => return Err(Fault::BadInsn),
                },
            };
            let m = self.map_at(map).ok_or(Fault::Mem)?;
            let old = m.atomic_slot(slot, at, size, op).ok_or(Fault::Mem)?;
            if insn.imm == BPF_CMPXCHG {
                self.regs[BPF_REG_0 as usize] = Reg::scalar(old);
            } else if insn.imm & BPF_FETCH != 0 {
                self.regs[s] = Reg::scalar(old);
            }
            return Ok(());
        }
        let old = self.read(base, insn.off, size)?;
        let trunc = |v: u64| if size == 4 { u64::from(v as u32) } else { v };
        let new = match insn.imm {
            BPF_XCHG => src.v,
            BPF_CMPXCHG => {
                let r0 = self.regs[BPF_REG_0 as usize].v;
                let new = if trunc(r0) == old.v { src.v } else { old.v };
                self.write(base, insn.off, size, Reg::scalar(new))?;
                self.regs[BPF_REG_0 as usize] = Reg::scalar(old.v);
                return Ok(());
            }
            imm => {
                let op = (imm & !BPF_FETCH) as u8;
                if !matches!(op, BPF_ADD | BPF_OR | BPF_AND | BPF_XOR) {
                    return Err(Fault::BadInsn);
                }
                alu64(op, 0, old.v, src.v).ok_or(Fault::BadInsn)?
            }
        };
        self.write(base, insn.off, size, Reg::scalar(trunc(new)))?;
        if insn.imm & BPF_FETCH != 0 {
            self.regs[s] = Reg::scalar(old.v);
        }
        Ok(())
    }

    #[inline(never)]
    fn map_lookup_helper(&mut self) -> Result<Reg, Fault> {
        let Region::MapPtr(m_idx) = self.regs[1].r else {
            return Err(Fault::Call);
        };
        let map = self.map_at(m_idx).ok_or(Fault::Call)?;
        let klen = map.key_size() as usize;
        if klen > BPF_MAX_KEY_SIZE as usize {
            return Err(Fault::Mem);
        }
        let mut key = [0u8; BPF_MAX_KEY_SIZE as usize];
        self.read_region_bytes(self.regs[2], &mut key[..klen])?;
        Ok(match map.lookup_slot(&key[..klen]) {
            Some(slot) => Reg {
                v: MAP_VAL_BASE,
                r: Region::MapVal { map: m_idx, slot },
            },
            None => Reg::scalar(0),
        })
    }

    #[inline(never)]
    fn map_update_helper(&mut self) -> Result<Reg, Fault> {
        let Region::MapPtr(m_idx) = self.regs[1].r else {
            return Err(Fault::Call);
        };
        let map = self.map_at(m_idx).ok_or(Fault::Call)?;
        let klen = map.key_size() as usize;
        let vlen = map.value_size() as usize;
        if klen > BPF_MAX_KEY_SIZE as usize {
            return Err(Fault::Mem);
        }
        let mut key = [0u8; BPF_MAX_KEY_SIZE as usize];
        self.read_region_bytes(self.regs[2], &mut key[..klen])?;
        let flags = self.regs[4].v;
        // Copy value before taking `map`'s lock so no two map locks ever nest
        let res = if self.regs[3].r == Region::Stack {
            let at = self.place(self.regs[3], 0, vlen, false)?;
            map.update(&key[..klen], &self.stack[at..at + vlen], flags)
        } else if vlen <= BPF_STACK_SIZE {
            let mut vbuf = [0u8; BPF_STACK_SIZE];
            self.read_region_bytes(self.regs[3], &mut vbuf[..vlen])?;
            map.update(&key[..klen], &vbuf[..vlen], flags)
        } else {
            let mut vbuf = match crate::util::kalloc::with_gfp(
                crate::mm::alloc::page_alloc::Gfp::ATOMIC,
                || crate::util::kmem::try_vec(vlen, 0u8),
            ) {
                Ok(v) => v,
                Err(e) => return Ok(Reg::scalar(i64::from(-(e as i32)) as u64)),
            };
            self.read_region_bytes(self.regs[3], &mut vbuf)?;
            map.update(&key[..klen], &vbuf, flags)
        };
        Ok(Reg::scalar(match res {
            Ok(()) => 0,
            Err(e) => i64::from(-(e as i32)) as u64,
        }))
    }

    #[inline(never)]
    fn map_delete_helper(&mut self) -> Result<Reg, Fault> {
        let Region::MapPtr(m_idx) = self.regs[1].r else {
            return Err(Fault::Call);
        };
        let map = self.map_at(m_idx).ok_or(Fault::Call)?;
        let klen = map.key_size() as usize;
        if klen > BPF_MAX_KEY_SIZE as usize {
            return Err(Fault::Mem);
        }
        let mut key = [0u8; BPF_MAX_KEY_SIZE as usize];
        self.read_region_bytes(self.regs[2], &mut key[..klen])?;
        Ok(Reg::scalar(match map.delete(&key[..klen]) {
            Ok(()) => 0,
            Err(e) => i64::from(-(e as i32)) as u64,
        }))
    }

    #[inline(never)]
    fn skb_load_bytes_helper(&mut self) -> Result<Reg, Fault> {
        if self.regs[1].r != Region::Ctx || self.regs[1].v != 0 {
            return Err(Fault::Call);
        }
        let off = self.regs[2].v as u32;
        let len = self.regs[4].v as u32 as usize;
        if len == 0 {
            return Err(Fault::Call);
        }
        let to = self.regs[3];
        let pkt_len = self.env.skb_data().map(|pkt| pkt.len());
        let in_bounds = off <= i32::MAX as u32
            && pkt_len.is_some_and(|plen| len <= plen && (off as usize) <= plen - len);
        if in_bounds {
            // Copy from skb_data into `to` (stack or map value), Spectre v1 clamped.
            let plen = pkt_len.ok_or(Fault::Call)?;
            let start = crate::util::array_index_nospec(off as usize, plen - len + 1);
            let at = self.place(to, 0, len, true)?;
            match to.r {
                Region::Stack => {
                    let pkt = self.env.skb_data().ok_or(Fault::Call)?;
                    if !pkt.copy_bits(start, &mut self.stack[at..at + len]) {
                        return Err(Fault::Mem);
                    }
                    self.spill[(at / 8)..=((at + len - 1) / 8)].fill(Region::None);
                }
                Region::MapVal { map, slot } => {
                    let pkt = self.env.skb_data().ok_or(Fault::Call)?;
                    let m = self.map_at(map).ok_or(Fault::Mem)?;
                    let mut at = at;
                    for d in pkt.skip(start).first(len).pieces() {
                        if !m.write_slot(slot, at, d) {
                            return Err(Fault::Mem);
                        }
                        at += d.len();
                    }
                }
                _ => return Err(Fault::Mem),
            }
            Ok(Reg::scalar(0))
        } else {
            self.zero_region_bytes(to, len)?;
            Ok(Reg::scalar(
                i64::from(-(KernelError::BadAddress as i32)) as u64
            ))
        }
    }

    fn call(&mut self, insn: &BpfInsn) -> Result<(), Fault> {
        if insn.src_reg() != 0 {
            return Err(Fault::Call);
        }
        let ret = match insn.imm {
            BPF_FUNC_MAP_LOOKUP_ELEM if !self.env.maps().is_empty() => self.map_lookup_helper()?,
            BPF_FUNC_MAP_UPDATE_ELEM if !self.env.maps().is_empty() => self.map_update_helper()?,
            BPF_FUNC_MAP_DELETE_ELEM if !self.env.maps().is_empty() => self.map_delete_helper()?,
            BPF_FUNC_SKB_LOAD_BYTES if self.env.skb_data().is_some() => {
                self.skb_load_bytes_helper()?
            }
            _ => {
                let mut args = [0u64; 5];
                for (a, r) in args.iter_mut().zip(&self.regs[1..=5]) {
                    *a = r.v;
                }
                let v = self.env.call(insn.imm, args).ok_or(Fault::Call)?;
                Reg::scalar(v)
            }
        };
        self.regs[BPF_REG_0 as usize] = ret;
        for r in &mut self.regs[1..=5] {
            *r = Reg::scalar(0);
        }
        Ok(())
    }

    /// Execute from instruction 0 until EXIT
    fn exec(&mut self, prog: &[BpfInsn]) -> Result<u64, Fault> {
        let mut pc = 0usize;
        let mut steps = 0u64;
        loop {
            steps += 1;
            if steps > MAX_STEPS {
                return Err(Fault::Budget);
            }
            if pc >= prog.len() {
                return Err(Fault::BadInsn);
            }
            pc = crate::util::array_index_nospec(pc, prog.len());
            let insn = &prog[pc];
            let code = insn.code;
            let (d, s) = (insn.dst_reg() as usize, insn.src_reg() as usize);
            if d >= MAX_BPF_REG || s >= MAX_BPF_REG {
                return Err(Fault::BadInsn);
            }
            let d = crate::util::array_index_nospec(d, MAX_BPF_REG);
            let s = crate::util::array_index_nospec(s, MAX_BPF_REG);
            pc += 1;
            match bpf_class(code) {
                BPF_ALU | BPF_ALU64 => self.alu(insn, d, s)?,
                BPF_LDX => {
                    let size = size_bytes(code);
                    let mut v = self.read(self.regs[s], insn.off, size)?;
                    match bpf_mode(code) {
                        BPF_MEM => {}
                        BPF_MEMSX if size < 8 => {
                            let sh = 64 - 8 * size as u32;
                            v = Reg::scalar((((v.v << sh) as i64) >> sh) as u64);
                        }
                        _ => return Err(Fault::BadInsn),
                    }
                    self.regs[d] = v;
                }
                BPF_ST if bpf_mode(code) == BPF_MEM => {
                    let v = Reg::scalar(i64::from(insn.imm) as u64);
                    self.write(self.regs[d], insn.off, size_bytes(code), v)?;
                }
                BPF_STX if bpf_mode(code) == BPF_MEM => {
                    let v = self.regs[s];
                    self.write(self.regs[d], insn.off, size_bytes(code), v)?;
                }
                BPF_STX if bpf_mode(code) == BPF_ATOMIC => self.atomic(insn, d, s)?,
                BPF_LD if code == BPF_LD | BPF_IMM | BPF_DW => {
                    if pc >= prog.len() {
                        return Err(Fault::BadInsn);
                    }
                    pc = crate::util::array_index_nospec(pc, prog.len());
                    let hi = &prog[pc];
                    self.regs[d] = match s as u8 {
                        0 => {
                            let v = u64::from(hi.imm as u32) << 32 | u64::from(insn.imm as u32);
                            Reg::scalar(v)
                        }
                        BPF_PSEUDO_MAP_FD => {
                            let idx = u16::try_from(insn.imm).map_err(|_| Fault::Mem)?;
                            if (idx as usize) >= self.env.maps().len() {
                                return Err(Fault::Mem);
                            }
                            let idx = crate::util::array_index_nospec(
                                idx as usize,
                                self.env.maps().len(),
                            ) as u16;
                            Reg {
                                v: MAP_PTR_BASE + u64::from(idx),
                                r: Region::MapPtr(idx),
                            }
                        }
                        BPF_PSEUDO_MAP_VALUE => {
                            let idx = u16::try_from(insn.imm).map_err(|_| Fault::Mem)?;
                            let m = self.map_at(idx).ok_or(Fault::Mem)?;
                            let idx = crate::util::array_index_nospec(
                                idx as usize,
                                self.env.maps().len(),
                            ) as u16;
                            if m.map_type() != super::map::BPF_MAP_TYPE_ARRAY
                                || m.max_entries() != 1
                            {
                                return Err(Fault::Mem);
                            }
                            let off = hi.imm as u32;
                            if off >= m.value_size() {
                                return Err(Fault::Mem);
                            }
                            Reg {
                                v: MAP_VAL_BASE + u64::from(off),
                                r: Region::MapVal { map: idx, slot: 0 },
                            }
                        }
                        _ => return Err(Fault::BadInsn),
                    };
                    pc += 1;
                }
                BPF_JMP | BPF_JMP32 => {
                    let w32 = bpf_class(code) == BPF_JMP32;
                    match bpf_op(code) {
                        BPF_EXIT if !w32 => return Ok(self.regs[BPF_REG_0 as usize].v),
                        BPF_CALL if !w32 => self.call(insn)?,
                        BPF_JA => {
                            let off = if w32 {
                                i64::from(insn.imm)
                            } else {
                                i64::from(insn.off)
                            };
                            pc = (pc as i64).wrapping_add(off) as usize;
                        }
                        op => {
                            let b = if bpf_src(code) == BPF_X {
                                self.regs[s].v
                            } else {
                                i64::from(insn.imm) as u64
                            };
                            let a = self.regs[d].v;
                            if cond(op, w32, a, b).ok_or(Fault::BadInsn)? {
                                pc = (pc as i64).wrapping_add(i64::from(insn.off)) as usize;
                            }
                        }
                    }
                }
                _ => return Err(Fault::BadInsn),
            }
        }
    }
}

/// Run `prog` against `env`: R0 at EXIT, or why it stopped
pub fn run<E: Env>(prog: &[BpfInsn], env: &mut E) -> Result<u64, Fault> {
    let mut vm = Vm {
        env,
        regs: [Reg::scalar(0); MAX_BPF_REG],
        stack: [0; BPF_STACK_SIZE],
        spill: [Region::None; BPF_STACK_SIZE / 8],
    };
    vm.regs[BPF_REG_1 as usize] = Reg {
        v: 0,
        r: Region::Ctx,
    };
    vm.regs[BPF_REG_10 as usize] = Reg {
        v: BPF_STACK_SIZE as u64,
        r: Region::Stack,
    };
    vm.exec(prog)
}
