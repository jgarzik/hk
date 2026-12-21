//! AArch64 ELF64 `ET_REL` module relocations and PLT veneers
//! (Linux `arch/arm64/kernel/module.c` and `module-plts.c`).

use crate::arch::{ModuleArchOps, ModulePlt};
use crate::util::error::KernelError;

const EM_AARCH64: u16 = 183;

const R_AARCH64_NONE: u32 = 0;
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_ABS32: u32 = 258;
const R_AARCH64_ABS16: u32 = 259;
const R_AARCH64_PREL64: u32 = 260;
const R_AARCH64_PREL32: u32 = 261;
const R_AARCH64_PREL16: u32 = 262;
const R_AARCH64_MOVW_UABS_G0: u32 = 263;
const R_AARCH64_MOVW_UABS_G0_NC: u32 = 264;
const R_AARCH64_MOVW_UABS_G1: u32 = 265;
const R_AARCH64_MOVW_UABS_G1_NC: u32 = 266;
const R_AARCH64_MOVW_UABS_G2: u32 = 267;
const R_AARCH64_MOVW_UABS_G2_NC: u32 = 268;
const R_AARCH64_MOVW_UABS_G3: u32 = 269;
const R_AARCH64_ADR_PREL_LO21: u32 = 274;
const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
const R_AARCH64_ADR_PREL_PG_HI21_NC: u32 = 276;
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
const R_AARCH64_TSTBR14: u32 = 279;
const R_AARCH64_CONDBR19: u32 = 280;
const R_AARCH64_JUMP26: u32 = 282;
const R_AARCH64_CALL26: u32 = 283;
const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;
const R_AARCH64_ADR_GOT_PAGE: u32 = 311;
const R_AARCH64_LD64_GOT_LO12_NC: u32 = 312;

fn emit_got_entry(slot: *mut u8, sym_val: u64) {
    // SAFETY: `ModulePlt::get_or_emit` guarantees `slot` has 8 writable bytes in MOD_RODATA.
    unsafe { core::ptr::write_unaligned(slot.cast::<u64>(), sym_val.to_le()) };
}

/// 16-byte unconditional 64-bit PLT veneer:
/// ```text
///   ldr x16, #8      (0x5800_0050)
///   br  x16          (0xd61f_0200)
///   .quad target
/// ```
/// Reaches any 64-bit address without ADRP range limits.
const PLT_ENTRY_BYTES: usize = 16;
const INSN_LDR_X16_PC_PLUS_8: u32 = 0x5800_0050;
const INSN_BR_X16: u32 = 0xd61f_0200;

fn check_signed_bits(v: i64, bits: u32) -> bool {
    let min = -(1i64 << (bits - 1));
    let max = (1i64 << (bits - 1)) - 1;
    (min..=max).contains(&v)
}

/// Read one 32-bit little-endian AArch64 instruction.
///
/// # Safety
/// `loc` must be readable for 4 bytes.
unsafe fn read_insn(loc: *mut u8) -> u32 {
    // SAFETY: caller contract.
    u32::from_le(unsafe { core::ptr::read_unaligned(loc.cast::<u32>()) })
}

/// Write one 32-bit little-endian AArch64 instruction.
///
/// # Safety
/// `loc` must be writable for 4 bytes.
unsafe fn write_insn(loc: *mut u8, insn: u32) {
    // SAFETY: caller contract.
    unsafe { core::ptr::write_unaligned(loc.cast::<u32>(), insn.to_le()) };
}

fn encode_adr_imm(insn: u32, imm: i64) -> u32 {
    let immlo = ((imm as u64) & 0x3) as u32;
    let immhi = (((imm as u64) >> 2) & 0x7_ffff) as u32;
    (insn & !((0x3 << 29) | (0x7_ffff << 5))) | (immlo << 29) | (immhi << 5)
}

fn encode_imm12(insn: u32, imm12: u32) -> u32 {
    (insn & !(0xfff << 10)) | ((imm12 & 0xfff) << 10)
}

fn encode_movw_imm16(insn: u32, imm16: u32) -> u32 {
    (insn & !(0xffff << 5)) | ((imm16 & 0xffff) << 5)
}

fn emit_plt_veneer(slot: *mut u8, target: u64) {
    // SAFETY: `ModulePlt::get_or_emit` guarantees `slot` has `PLT_ENTRY_BYTES` (16)
    // writable bytes inside the module's text region.
    unsafe {
        write_insn(slot, INSN_LDR_X16_PC_PLUS_8);
        write_insn(slot.add(4), INSN_BR_X16);
        core::ptr::write_unaligned(slot.add(8).cast::<u64>(), target.to_le());
    }
}

fn patch_branch26(place: u64, target: u64, insn: u32) -> Option<u32> {
    let delta = target.wrapping_sub(place) as i64;
    if (delta & 3) != 0 {
        return None;
    }
    let imm26 = delta >> 2;
    if !check_signed_bits(imm26, 26) {
        return None;
    }
    Some((insn & !0x03ff_ffff) | ((imm26 as u32) & 0x03ff_ffff))
}

impl ModuleArchOps for super::Aarch64Arch {
    const ELF_MACHINE: u16 = EM_AARCH64;
    const ARCH_NAME: &'static str = "aarch64";
    const PLT_ENTRY_SIZE: usize = PLT_ENTRY_BYTES;

    fn needs_plt_slot(r_type: u32) -> bool {
        matches!(r_type, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
    }

    fn needs_got_slot(r_type: u32) -> bool {
        matches!(r_type, R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC)
    }

    fn reloc_width(r_type: u32) -> u64 {
        match r_type {
            R_AARCH64_NONE => 0,
            R_AARCH64_ABS64 | R_AARCH64_PREL64 => 8,
            R_AARCH64_ABS16 | R_AARCH64_PREL16 => 2,
            _ => 4,
        }
    }

    unsafe fn apply_relocate_add(
        loc: *mut u8,
        r_type: u32,
        sym_val: u64,
        addend: i64,
        plt: &mut ModulePlt,
        got: &mut ModulePlt,
    ) -> Result<(), KernelError> {
        let place = loc as u64;
        let val = sym_val.wrapping_add_signed(addend);

        match r_type {
            R_AARCH64_NONE => Ok(()),
            R_AARCH64_ABS64 | R_AARCH64_ABS32 | R_AARCH64_ABS16 | R_AARCH64_PREL64
            | R_AARCH64_PREL32 | R_AARCH64_PREL16 => {
                // SAFETY: caller guarantees `loc` is writable for `reloc_width(r_type)` bytes.
                unsafe { reloc_data(loc, r_type, place, val) }
            }
            R_AARCH64_MOVW_UABS_G0
            | R_AARCH64_MOVW_UABS_G0_NC
            | R_AARCH64_MOVW_UABS_G1
            | R_AARCH64_MOVW_UABS_G1_NC
            | R_AARCH64_MOVW_UABS_G2
            | R_AARCH64_MOVW_UABS_G2_NC
            | R_AARCH64_MOVW_UABS_G3
            | R_AARCH64_ADR_PREL_LO21
            | R_AARCH64_ADR_PREL_PG_HI21
            | R_AARCH64_ADR_PREL_PG_HI21_NC
            | R_AARCH64_ADD_ABS_LO12_NC
            | R_AARCH64_LDST8_ABS_LO12_NC
            | R_AARCH64_LDST16_ABS_LO12_NC
            | R_AARCH64_LDST32_ABS_LO12_NC
            | R_AARCH64_LDST64_ABS_LO12_NC
            | R_AARCH64_LDST128_ABS_LO12_NC => {
                // SAFETY: caller guarantees `loc` is writable for 4 bytes.
                unsafe { reloc_imm_insn(loc, r_type, place, val) }
            }
            R_AARCH64_TSTBR14
            | R_AARCH64_CONDBR19
            | R_AARCH64_CALL26
            | R_AARCH64_JUMP26
            | R_AARCH64_ADR_GOT_PAGE
            | R_AARCH64_LD64_GOT_LO12_NC => {
                // SAFETY: caller guarantees `loc` is writable for 4 bytes.
                unsafe { reloc_branch_or_got(loc, r_type, place, val, plt, got) }
            }
            _ => Err(KernelError::ExecFormat),
        }
    }
}

/// Read, transform, and write back one 32-bit AArch64 instruction at `loc`.
///
/// # Safety
/// `loc` must be valid for unaligned 4-byte reads and writes.
#[inline]
unsafe fn patch_insn(loc: *mut u8, f: impl FnOnce(u32) -> u32) {
    // SAFETY: caller contract.
    let insn = unsafe { read_insn(loc) };
    // SAFETY: caller contract.
    unsafe { write_insn(loc, f(insn)) };
}

/// Apply absolute and PC-relative data relocations (`ABS{16,32,64}`, `PREL{16,32,64}`).
///
/// # Safety
/// `loc` must be writable for the relocation width of `r_type`.
unsafe fn reloc_data(loc: *mut u8, r_type: u32, place: u64, val: u64) -> Result<(), KernelError> {
    match r_type {
        R_AARCH64_ABS64 => {
            // SAFETY: caller contract (8 bytes).
            unsafe { core::ptr::write_unaligned(loc.cast::<u64>(), val.to_le()) };
        }
        R_AARCH64_ABS32 => {
            let sval = val as i64;
            if sval < i64::from(i32::MIN) || sval > i64::from(u32::MAX) {
                return Err(KernelError::ExecFormat);
            }
            // SAFETY: caller contract (4 bytes).
            unsafe { core::ptr::write_unaligned(loc.cast::<u32>(), (val as u32).to_le()) };
        }
        R_AARCH64_ABS16 => {
            let sval = val as i64;
            if sval < i64::from(i16::MIN) || sval > i64::from(u16::MAX) {
                return Err(KernelError::ExecFormat);
            }
            // SAFETY: caller contract (2 bytes).
            unsafe { core::ptr::write_unaligned(loc.cast::<u16>(), (val as u16).to_le()) };
        }
        R_AARCH64_PREL64 => {
            let delta = val.wrapping_sub(place);
            // SAFETY: caller contract (8 bytes).
            unsafe { core::ptr::write_unaligned(loc.cast::<u64>(), delta.to_le()) };
        }
        R_AARCH64_PREL32 => {
            let delta = val.wrapping_sub(place) as i64;
            let v = i32::try_from(delta).map_err(|_| KernelError::ExecFormat)?;
            // SAFETY: caller contract (4 bytes).
            unsafe { core::ptr::write_unaligned(loc.cast::<i32>(), v.to_le()) };
        }
        R_AARCH64_PREL16 => {
            let delta = val.wrapping_sub(place) as i64;
            let v = i16::try_from(delta).map_err(|_| KernelError::ExecFormat)?;
            // SAFETY: caller contract (2 bytes).
            unsafe { core::ptr::write_unaligned(loc.cast::<i16>(), v.to_le()) };
        }
        _ => return Err(KernelError::ExecFormat),
    }
    Ok(())
}

/// Apply `MOVW`, `ADR`/`ADRP`, and `ADD`/`LDST` immediate instruction relocations.
///
/// # Safety
/// `loc` must be writable for 4 bytes.
unsafe fn reloc_imm_insn(
    loc: *mut u8,
    r_type: u32,
    place: u64,
    val: u64,
) -> Result<(), KernelError> {
    match r_type {
        R_AARCH64_MOVW_UABS_G0
        | R_AARCH64_MOVW_UABS_G0_NC
        | R_AARCH64_MOVW_UABS_G1
        | R_AARCH64_MOVW_UABS_G1_NC
        | R_AARCH64_MOVW_UABS_G2
        | R_AARCH64_MOVW_UABS_G2_NC
        | R_AARCH64_MOVW_UABS_G3 => {
            let (shift, check) = match r_type {
                R_AARCH64_MOVW_UABS_G0 => (0u32, true),
                R_AARCH64_MOVW_UABS_G0_NC => (0u32, false),
                R_AARCH64_MOVW_UABS_G1 => (16u32, true),
                R_AARCH64_MOVW_UABS_G1_NC => (16u32, false),
                R_AARCH64_MOVW_UABS_G2 => (32u32, true),
                R_AARCH64_MOVW_UABS_G2_NC => (32u32, false),
                _ => (48u32, false),
            };
            if check && (val >> (shift + 16)) != 0 {
                return Err(KernelError::ExecFormat);
            }
            let imm16 = ((val >> shift) & 0xffff) as u32;
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| encode_movw_imm16(i, imm16)) };
        }
        R_AARCH64_ADR_PREL_LO21 => {
            let delta = val.wrapping_sub(place) as i64;
            if !check_signed_bits(delta, 21) {
                return Err(KernelError::ExecFormat);
            }
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| encode_adr_imm(i, delta)) };
        }
        R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC => {
            let page_delta = ((val & !0xfff).wrapping_sub(place & !0xfff) as i64) >> 12;
            if r_type == R_AARCH64_ADR_PREL_PG_HI21 && !check_signed_bits(page_delta, 21) {
                return Err(KernelError::ExecFormat);
            }
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| encode_adr_imm(i, page_delta)) };
        }
        R_AARCH64_ADD_ABS_LO12_NC | R_AARCH64_LDST8_ABS_LO12_NC => {
            let imm12 = (val & 0xfff) as u32;
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| encode_imm12(i, imm12)) };
        }
        R_AARCH64_LDST16_ABS_LO12_NC
        | R_AARCH64_LDST32_ABS_LO12_NC
        | R_AARCH64_LDST64_ABS_LO12_NC
        | R_AARCH64_LDST128_ABS_LO12_NC => {
            let shift = match r_type {
                R_AARCH64_LDST16_ABS_LO12_NC => 1u32,
                R_AARCH64_LDST32_ABS_LO12_NC => 2u32,
                R_AARCH64_LDST64_ABS_LO12_NC => 3u32,
                _ => 4u32,
            };
            if (val & ((1 << shift) - 1)) != 0 {
                return Err(KernelError::ExecFormat);
            }
            let imm12 = ((val & 0xfff) >> shift) as u32;
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| encode_imm12(i, imm12)) };
        }
        _ => return Err(KernelError::ExecFormat),
    }
    Ok(())
}

/// Apply branch (`TSTBR14`, `CONDBR19`, `CALL26`/`JUMP26` with PLT veneers)
/// and GOT (`ADR_GOT_PAGE`, `LD64_GOT_LO12_NC`) instruction relocations.
///
/// # Safety
/// `loc` must be writable for 4 bytes.
unsafe fn reloc_branch_or_got(
    loc: *mut u8,
    r_type: u32,
    place: u64,
    val: u64,
    plt: &mut ModulePlt,
    got: &mut ModulePlt,
) -> Result<(), KernelError> {
    match r_type {
        R_AARCH64_TSTBR14 | R_AARCH64_CONDBR19 => {
            let bits = if r_type == R_AARCH64_TSTBR14 { 14 } else { 19 };
            let delta = val.wrapping_sub(place) as i64;
            if (delta & 3) != 0 || !check_signed_bits(delta >> 2, bits) {
                return Err(KernelError::ExecFormat);
            }
            let mask = (1u32 << bits) - 1;
            let imm = ((delta >> 2) as u32) & mask;
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| (i & !(mask << 5)) | (imm << 5)) };
        }
        R_AARCH64_CALL26 | R_AARCH64_JUMP26 => {
            // SAFETY: caller contract.
            let insn = unsafe { read_insn(loc) };
            let patched = match patch_branch26(place, val, insn) {
                Some(p) => p,
                None => {
                    let veneer = plt
                        .get_or_emit(val, PLT_ENTRY_BYTES, emit_plt_veneer)
                        .ok_or(KernelError::ExecFormat)?;
                    patch_branch26(place, veneer, insn).ok_or(KernelError::ExecFormat)?
                }
            };
            // SAFETY: caller contract.
            unsafe { write_insn(loc, patched) };
        }
        R_AARCH64_ADR_GOT_PAGE => {
            let slot = got
                .get_or_emit(val, 8, emit_got_entry)
                .ok_or(KernelError::ExecFormat)?;
            let page_delta = ((slot & !0xfff).wrapping_sub(place & !0xfff) as i64) >> 12;
            if !check_signed_bits(page_delta, 21) {
                return Err(KernelError::ExecFormat);
            }
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| encode_adr_imm(i, page_delta)) };
        }
        R_AARCH64_LD64_GOT_LO12_NC => {
            let slot = got
                .get_or_emit(val, 8, emit_got_entry)
                .ok_or(KernelError::ExecFormat)?;
            if (slot & 7) != 0 {
                return Err(KernelError::ExecFormat);
            }
            let imm12 = ((slot & 0xfff) >> 3) as u32;
            // SAFETY: caller contract.
            unsafe { patch_insn(loc, |i| encode_imm12(i, imm12)) };
        }
        _ => return Err(KernelError::ExecFormat),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::aarch64::Aarch64Arch;

    #[test]
    fn arm64_adrp_add_and_plt_veneer() {
        let mut code = [0u8; 64];
        let mut plt_buf = [0u8; 64];
        let mut got_buf = [0u8; 32];
        // SAFETY: `plt_buf` holds 4 PLT entries.
        let mut plt = unsafe { ModulePlt::new(plt_buf.as_mut_ptr(), 4) };
        // SAFETY: `got_buf` holds 4 GOT entries.
        let mut got = unsafe { ModulePlt::new(got_buf.as_mut_ptr(), 4) };

        // ADRP x0, #0 (0x90000000) targeting +2 pages
        let adrp_loc = code.as_mut_ptr();
        let target_page = ((adrp_loc as u64) & !0xfff) + 0x2000;
        // SAFETY: `code` is 64 writable bytes.
        unsafe {
            write_insn(adrp_loc, 0x9000_0000);
            Aarch64Arch::apply_relocate_add(
                adrp_loc,
                R_AARCH64_ADR_PREL_PG_HI21,
                target_page + 0x348,
                0,
                &mut plt,
                &mut got,
            )
            .unwrap();
            let got = read_insn(adrp_loc);
            // page_delta = +2 -> immlo = 2 (bits 30:29), immhi = 0
            assert_eq!(got, 0x9000_0000 | (2 << 29));
        }

        // LDST64_ABS_LO12_NC: offset 0x348 -> imm12 = 0x348 >> 3 = 0x69
        // SAFETY: `code` is 64 writable bytes.
        unsafe {
            let ldst_loc = code.as_mut_ptr().add(4);
            write_insn(ldst_loc, 0xf940_0000); // ldr x0, [x0]
            Aarch64Arch::apply_relocate_add(
                ldst_loc,
                R_AARCH64_LDST64_ABS_LO12_NC,
                target_page + 0x348,
                0,
                &mut plt,
                &mut got,
            )
            .unwrap();
            assert_eq!(read_insn(ldst_loc), 0xf940_0000 | (0x69 << 10));
        }

        // CALL26 out of ±128 MiB range -> emits PLT veneer and deduplicates
        let far_target = (code.as_ptr() as u64).wrapping_add(0x4000_0000);
        // SAFETY: `code` and `plt_buf` are valid writable buffers.
        unsafe {
            let bl_loc = code.as_mut_ptr().add(8);
            write_insn(bl_loc, 0x9400_0000); // bl #0
            Aarch64Arch::apply_relocate_add(
                bl_loc,
                R_AARCH64_CALL26,
                far_target,
                0,
                &mut plt,
                &mut got,
            )
            .unwrap();
            let v0_insn0 = u32::from_le_bytes(plt_buf[0..4].try_into().unwrap());
            let v0_insn1 = u32::from_le_bytes(plt_buf[4..8].try_into().unwrap());
            let v0_addr = u64::from_le_bytes(plt_buf[8..16].try_into().unwrap());
            assert_eq!(v0_insn0, INSN_LDR_X16_PC_PLUS_8);
            assert_eq!(v0_insn1, INSN_BR_X16);
            assert_eq!(v0_addr, far_target);
        }
    }
}
