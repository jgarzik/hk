//! The ELF64 file format (Linux include/uapi/linux/elf.h and
//! elf-em.h): the constants and the on-disk structures that the exec
//! loader (`task/binfmt_elf.rs`) and the module loader
//! (`module/elf.rs`) read. Relocation types are per machine and live
//! with each arch.

/// The first bytes of e_ident (Linux ELFMAG)
pub const ELFMAG: [u8; 4] = *b"\x7fELF";
/// e_ident index of the file class
pub const EI_CLASS: usize = 4;
/// e_ident index of the data encoding
pub const EI_DATA: usize = 5;
/// File class: 64-bit objects
pub const ELFCLASS64: u8 = 2;
/// Data encoding: little endian
pub const ELFDATA2LSB: u8 = 1;

/// e_type: relocatable file
pub const ET_REL: u16 = 1;
/// e_type: executable
pub const ET_EXEC: u16 = 2;
/// e_type: shared object, or PIE
pub const ET_DYN: u16 = 3;

/// e_machine: x86-64
#[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
pub const EM_X86_64: u16 = 62;
/// e_machine: aarch64
#[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
pub const EM_AARCH64: u16 = 183;

/// p_type: loadable segment
pub const PT_LOAD: u32 = 1;
/// p_type: dynamic linking information
pub const PT_DYNAMIC: u32 = 2;
/// p_type: program interpreter
pub const PT_INTERP: u32 = 3;

/// p_flags: executable
pub const PF_X: u32 = 0x1;
/// p_flags: writable
pub const PF_W: u32 = 0x2;
/// p_flags: readable
pub const PF_R: u32 = 0x4;

/// d_tag: end of the dynamic table
pub const DT_NULL: u64 = 0;
/// d_tag: address of the RELA table
pub const DT_RELA: u64 = 7;
/// d_tag: size of the RELA table in bytes
pub const DT_RELASZ: u64 = 8;
/// d_tag: size of one RELA entry
pub const DT_RELAENT: u64 = 9;

/// sh_type: symbol table
pub const SHT_SYMTAB: u32 = 2;
/// sh_type: string table
pub const SHT_STRTAB: u32 = 3;
/// sh_type: relocations with addends
pub const SHT_RELA: u32 = 4;
/// sh_type: occupies no file space
pub const SHT_NOBITS: u32 = 8;

/// sh_flags: writable
pub const SHF_WRITE: u64 = 0x1;
/// sh_flags: occupies memory at run time
pub const SHF_ALLOC: u64 = 0x2;
/// sh_flags: executable
pub const SHF_EXECINSTR: u64 = 0x4;

/// st_shndx: undefined symbol
pub const SHN_UNDEF: u16 = 0;
/// st_shndx: first reserved index
pub const SHN_LORESERVE: u16 = 0xff00;
/// st_shndx: absolute value
pub const SHN_ABS: u16 = 0xfff1;
/// st_shndx: common symbol
pub const SHN_COMMON: u16 = 0xfff2;

/// Symbol binding: weak
pub const STB_WEAK: u8 = 2;

/// A symbol's binding, from st_info (Linux ELF64_ST_BIND)
pub const fn elf64_st_bind(info: u8) -> u8 {
    info >> 4
}

/// A relocation's symbol index, from r_info (Linux ELF64_R_SYM)
pub const fn elf64_r_sym(info: u64) -> u32 {
    (info >> 32) as u32
}

/// A relocation's type, from r_info (Linux ELF64_R_TYPE)
pub const fn elf64_r_type(info: u64) -> u32 {
    (info & 0xffff_ffff) as u32
}

/// The file header (Linux Elf64_Ehdr)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Ehdr {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}
crate::pod!(Elf64Ehdr {
    e_ident,
    e_type,
    e_machine,
    e_version,
    e_entry,
    e_phoff,
    e_shoff,
    e_flags,
    e_ehsize,
    e_phentsize,
    e_phnum,
    e_shentsize,
    e_shnum,
    e_shstrndx
});

/// A program header (Linux Elf64_Phdr)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}
crate::pod!(Elf64Phdr {
    p_type,
    p_flags,
    p_offset,
    p_vaddr,
    p_paddr,
    p_filesz,
    p_memsz,
    p_align
});

/// A section header (Linux Elf64_Shdr)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}
crate::pod!(Elf64Shdr {
    sh_name,
    sh_type,
    sh_flags,
    sh_addr,
    sh_offset,
    sh_size,
    sh_link,
    sh_info,
    sh_addralign,
    sh_entsize
});

/// A symbol (Linux Elf64_Sym)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}
crate::pod!(Elf64Sym {
    st_name,
    st_info,
    st_other,
    st_shndx,
    st_value,
    st_size
});

/// A relocation with an addend (Linux Elf64_Rela)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}
crate::pod!(Elf64Rela {
    r_offset,
    r_info,
    r_addend
});

/// A dynamic table entry (Linux Elf64_Dyn; `d_val` is its union)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Dyn {
    pub d_tag: u64,
    pub d_val: u64,
}
crate::pod!(Elf64Dyn { d_tag, d_val });

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    /// The on-disk sizes the format fixes
    #[test]
    fn layout() {
        assert_eq!(size_of::<Elf64Ehdr>(), 64);
        assert_eq!(size_of::<Elf64Phdr>(), 56);
        assert_eq!(size_of::<Elf64Shdr>(), 64);
        assert_eq!(size_of::<Elf64Sym>(), 24);
        assert_eq!(size_of::<Elf64Rela>(), 24);
        assert_eq!(size_of::<Elf64Dyn>(), 16);
    }

    #[test]
    fn info_fields() {
        let info = (7u64 << 32) | 0x101;
        assert_eq!((elf64_r_sym(info), elf64_r_type(info)), (7, 0x101));
        assert_eq!(elf64_st_bind(STB_WEAK << 4 | 2), STB_WEAK);
    }
}
