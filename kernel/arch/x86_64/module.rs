//! x86-64 ELF64 `ET_REL` module relocations (Linux `arch/x86/kernel/module.c`).

use crate::arch::{ModuleArchOps, ModulePlt};
use crate::util::error::KernelError;

const EM_X86_64: u16 = 62;

const R_X86_64_NONE: u32 = 0;
const R_X86_64_64: u32 = 1;
const R_X86_64_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;
const R_X86_64_GOTPCREL: u32 = 9;
const R_X86_64_32: u32 = 10;
const R_X86_64_32S: u32 = 11;
const R_X86_64_PC64: u32 = 24;
const R_X86_64_GOTPCRELX: u32 = 41;
const R_X86_64_REX_GOTPCRELX: u32 = 42;

fn emit_got_entry(slot: *mut u8, sym_val: u64) {
    // SAFETY: `ModulePlt::get_or_emit` guarantees `slot` has 8 writable bytes in MOD_RODATA.
    unsafe { core::ptr::write_unaligned(slot.cast::<u64>(), sym_val.to_le()) };
}

impl ModuleArchOps for super::X86_64Arch {
    const ELF_MACHINE: u16 = EM_X86_64;
    const ARCH_NAME: &'static str = "x86_64";
    const PLT_ENTRY_SIZE: usize = 0;

    fn needs_plt_slot(_r_type: u32) -> bool {
        false
    }

    fn needs_got_slot(r_type: u32) -> bool {
        matches!(
            r_type,
            R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX
        )
    }

    fn reloc_width(r_type: u32) -> u64 {
        match r_type {
            R_X86_64_NONE => 0,
            R_X86_64_64 | R_X86_64_PC64 => 8,
            _ => 4,
        }
    }

    unsafe fn apply_relocate_add(
        loc: *mut u8,
        r_type: u32,
        sym_val: u64,
        addend: i64,
        _plt: &mut ModulePlt,
        got: &mut ModulePlt,
    ) -> Result<(), KernelError> {
        let place = loc as u64;
        let val = sym_val.wrapping_add_signed(addend);

        match r_type {
            R_X86_64_NONE => Ok(()),
            R_X86_64_64 => {
                // SAFETY: caller guarantees `loc` is writable for at least 8 bytes.
                unsafe { core::ptr::write_unaligned(loc.cast::<u64>(), val) };
                Ok(())
            }
            R_X86_64_32 => {
                let v = u32::try_from(val).map_err(|_| KernelError::ExecFormat)?;
                // SAFETY: caller guarantees `loc` is writable for at least 4 bytes.
                unsafe { core::ptr::write_unaligned(loc.cast::<u32>(), v) };
                Ok(())
            }
            R_X86_64_32S => {
                let v = i32::try_from(val as i64).map_err(|_| KernelError::ExecFormat)?;
                // SAFETY: caller guarantees `loc` is writable for at least 4 bytes.
                unsafe { core::ptr::write_unaligned(loc.cast::<i32>(), v) };
                Ok(())
            }
            R_X86_64_PC32 | R_X86_64_PLT32 => {
                let delta = val.wrapping_sub(place) as i64;
                let v = i32::try_from(delta).map_err(|_| KernelError::ExecFormat)?;
                // SAFETY: caller guarantees `loc` is writable for at least 4 bytes.
                unsafe { core::ptr::write_unaligned(loc.cast::<i32>(), v) };
                Ok(())
            }
            R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
                let slot = got
                    .get_or_emit(sym_val, 8, emit_got_entry)
                    .ok_or(KernelError::ExecFormat)?;
                let delta = slot.wrapping_add_signed(addend).wrapping_sub(place) as i64;
                let v = i32::try_from(delta).map_err(|_| KernelError::ExecFormat)?;
                // SAFETY: caller guarantees `loc` is writable for at least 4 bytes.
                unsafe { core::ptr::write_unaligned(loc.cast::<i32>(), v) };
                Ok(())
            }
            R_X86_64_PC64 => {
                let delta = val.wrapping_sub(place);
                // SAFETY: caller guarantees `loc` is writable for at least 8 bytes.
                unsafe { core::ptr::write_unaligned(loc.cast::<u64>(), delta) };
                Ok(())
            }
            _ => Err(KernelError::ExecFormat),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::X86_64Arch;

    #[test]
    fn x86_relocs_basic_and_overflow() {
        let mut buf = [0u8; 16];
        let mut got_buf = [0u8; 32];
        // SAFETY: empty PLT is unused on x86-64.
        let mut plt = unsafe { ModulePlt::new(core::ptr::null_mut(), 0) };
        // SAFETY: `got_buf` holds 4 GOT entries.
        let mut got = unsafe { ModulePlt::new(got_buf.as_mut_ptr(), 4) };

        // R_X86_64_64
        // SAFETY: `buf` has 16 writable bytes.
        unsafe {
            X86_64Arch::apply_relocate_add(
                buf.as_mut_ptr(),
                R_X86_64_64,
                0xffff_ffff_8010_0000,
                0x20,
                &mut plt,
                &mut got,
            )
            .unwrap();
        }
        assert_eq!(
            u64::from_le_bytes(buf[..8].try_into().unwrap()),
            0xffff_ffff_8010_0020
        );

        // R_X86_64_32S (kernel high-half address fits signed 32-bit)
        // SAFETY: `buf` has 16 writable bytes.
        unsafe {
            X86_64Arch::apply_relocate_add(
                buf.as_mut_ptr(),
                R_X86_64_32S,
                0xffff_ffff_c000_1234,
                0,
                &mut plt,
                &mut got,
            )
            .unwrap();
        }
        assert_eq!(
            i32::from_le_bytes(buf[..4].try_into().unwrap()),
            0xc000_1234u32 as i32
        );

        // R_X86_64_32 overflow
        // SAFETY: `buf` has 16 writable bytes.
        let err = unsafe {
            X86_64Arch::apply_relocate_add(
                buf.as_mut_ptr(),
                R_X86_64_32,
                0x1_0000_0000,
                0,
                &mut plt,
                &mut got,
            )
        };
        assert_eq!(err, Err(KernelError::ExecFormat));

        // R_X86_64_PC32 relative to loc
        let p = buf.as_mut_ptr();
        let sym = (p as u64).wrapping_add(0x1000);
        // SAFETY: `buf` has 16 writable bytes.
        unsafe {
            X86_64Arch::apply_relocate_add(p, R_X86_64_PC32, sym, -4, &mut plt, &mut got).unwrap();
        }
        assert_eq!(i32::from_le_bytes(buf[..4].try_into().unwrap()), 0x0ffc);

        // R_X86_64_GOTPCREL emits 8-byte GOT entry and patches PC-relative offset
        // SAFETY: `buf` and `got_buf` are valid writable buffers.
        unsafe {
            X86_64Arch::apply_relocate_add(
                p,
                R_X86_64_GOTPCREL,
                0xffff_ffff_8020_3456,
                -4,
                &mut plt,
                &mut got,
            )
            .unwrap();
        }
        assert_eq!(
            u64::from_le_bytes(got_buf[..8].try_into().unwrap()),
            0xffff_ffff_8020_3456
        );

        // Unknown reloc rejected
        // SAFETY: `buf` has 16 writable bytes.
        let err = unsafe { X86_64Arch::apply_relocate_add(p, 999, 0, 0, &mut plt, &mut got) };
        assert_eq!(err, Err(KernelError::ExecFormat));
    }
}
