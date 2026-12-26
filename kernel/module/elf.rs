//! ELF64 `ET_REL` parser, W^X section layout, symbol/CRC resolution, and
//! relocation application (Linux `kernel/module/main.c`, `version.c`,
//! `strict_rwx.c`).

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::CStr;
use core::mem::{offset_of, size_of};

use crate::arch::{CurrentArch, ModuleArchOps, ModulePlt};
use crate::util::error::KernelError;
use crate::util::kmem;
use crate::util::pod::FromBytes;

use super::loader::{Module, ResolvedSymbol};
use super::mem::{ModMemory, ModRegion};
use super::{
    KernelSymbol, MODULE_INIT_IGNORE_MODVERSIONS, MODULE_INIT_IGNORE_VERMAGIC, MODULE_NAME_LEN,
    ModVersionInfo, ThisModule, cstr_from_array, kernel_vermagic,
};

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_REL: u16 = 1;

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;

const STB_WEAK: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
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

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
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

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}
crate::pod!(Elf64Sym {
    st_name,
    st_info,
    st_other,
    st_shndx,
    st_value,
    st_size
});

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}
crate::pod!(Elf64Rela {
    r_offset,
    r_info,
    r_addend
});

/// The `T` at byte offset `off` of `data`, at any alignment: ENOEXEC if
/// the image ends first
fn read_struct<T: FromBytes>(data: &[u8], off: usize) -> Result<T, KernelError> {
    data.get(off..)
        .and_then(T::read_from)
        .ok_or(KernelError::ExecFormat)
}

fn cstr_at(table: &[u8], off: u32) -> Result<&str, KernelError> {
    let start = off as usize;
    if start >= table.len() {
        return Err(KernelError::ExecFormat);
    }
    let tail = &table[start..];
    let len = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(KernelError::ExecFormat)?;
    core::str::from_utf8(&tail[..len]).map_err(|_| KernelError::ExecFormat)
}

fn section_bytes<'a>(data: &'a [u8], sh: &Elf64Shdr) -> Result<&'a [u8], KernelError> {
    if sh.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    let off = usize::try_from(sh.sh_offset).map_err(|_| KernelError::ExecFormat)?;
    let sz = usize::try_from(sh.sh_size).map_err(|_| KernelError::ExecFormat)?;
    let end = off.checked_add(sz).ok_or(KernelError::ExecFormat)?;
    data.get(off..end).ok_or(KernelError::ExecFormat)
}

/// Parsed `.modinfo` metadata.
pub struct ModInfo {
    pub name: Option<String>,
    pub vermagic: Option<String>,
}

/// Parse NUL-separated `key=value` entries from `.modinfo` (Linux `get_modinfo`).
pub fn parse_modinfo(sec: &[u8]) -> Result<ModInfo, KernelError> {
    let mut info = ModInfo {
        name: None,
        vermagic: None,
    };
    let mut i = 0;
    while i < sec.len() {
        while i < sec.len() && sec[i] == 0 {
            i += 1;
        }
        if i >= sec.len() {
            break;
        }
        let end = sec[i..]
            .iter()
            .position(|&b| b == 0)
            .map_or(sec.len(), |p| i + p);
        let entry = core::str::from_utf8(&sec[i..end]).map_err(|_| KernelError::ExecFormat)?;
        if let Some((k, v)) = entry.split_once('=') {
            match k {
                "name" => info.name = Some(v.to_string()),
                "vermagic" => info.vermagic = Some(v.to_string()),
                _ => {}
            }
        }
        i = end + 1;
    }
    Ok(info)
}

/// Check vermagic compatibility (Linux `same_magic`: if CRCs are present, the
/// leading release token may differ; otherwise exact match).
pub fn vermagic_matches(mod_magic: &str, kernel_magic: &str, has_crcs: bool) -> bool {
    if has_crcs {
        let a = mod_magic
            .find(' ')
            .map_or(mod_magic, |idx| &mod_magic[idx..]);
        let b = kernel_magic
            .find(' ')
            .map_or(kernel_magic, |idx| &kernel_magic[idx..]);
        a == b
    } else {
        mod_magic == kernel_magic
    }
}

/// One symbol exported by a loaded module (from its `__ksymtab`).
#[derive(Clone)]
pub struct ExportedSym {
    pub name: String,
    pub addr: usize,
    pub crc: u32,
}

/// Loaded, relocated, W^X-sealed ELF image ready for `init()`.
pub struct LoadedImage {
    pub name: String,
    pub mem: ModMemory,
    pub init_fn: Option<extern "C" fn() -> i32>,
    pub exit_fn: Option<extern "C" fn()>,
    pub deps: Vec<Arc<Module>>,
    pub exports: Vec<ExportedSym>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegionKind {
    None,
    Text,
    Rodata,
    Data,
}

fn classify_section(sh: &Elf64Shdr) -> Result<RegionKind, KernelError> {
    if sh.sh_flags & SHF_ALLOC == 0 {
        return Ok(RegionKind::None);
    }
    let write = sh.sh_flags & SHF_WRITE != 0;
    let exec = sh.sh_flags & SHF_EXECINSTR != 0;
    if write && exec {
        // Linux `module_enforce_rwx_sections`: reject W|X sections outright.
        return Err(KernelError::ExecFormat);
    }
    if exec {
        Ok(RegionKind::Text)
    } else if write {
        Ok(RegionKind::Data)
    } else {
        Ok(RegionKind::Rodata)
    }
}

fn align_up(v: usize, align: usize) -> Result<usize, KernelError> {
    let a = align.max(1);
    if !a.is_power_of_two() {
        return Err(KernelError::ExecFormat);
    }
    v.checked_add(a - 1)
        .map(|x| x & !(a - 1))
        .ok_or(KernelError::ExecFormat)
}

/// Parsed `__versions` table mapping imported symbol name -> expected CRC32.
struct VersionTable {
    entries: Vec<(String, u32)>,
}

impl VersionTable {
    fn parse(
        vers_sec: Option<&[u8]>,
        ext_crc: Option<&[u8]>,
        ext_name: Option<&[u8]>,
    ) -> Result<Self, KernelError> {
        let mut entries = Vec::new();
        if let (Some(crcs), Some(names)) = (ext_crc, ext_name) {
            if !crcs.len().is_multiple_of(4) {
                return Err(KernelError::ExecFormat);
            }
            let mut npos = 0usize;
            for &[b0, b1, b2, b3] in crcs.as_chunks::<4>().0 {
                let crc = u32::from_le_bytes([b0, b1, b2, b3]);
                let rel_end = names[npos..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(KernelError::ExecFormat)?;
                let name = core::str::from_utf8(&names[npos..npos + rel_end])
                    .map_err(|_| KernelError::ExecFormat)?;
                kmem::try_reserve(&mut entries, 1)?;
                entries.push((name.to_string(), crc));
                npos += rel_end + 1;
            }
            return Ok(Self { entries });
        }
        if let Some(sec) = vers_sec {
            let stride = size_of::<ModVersionInfo>();
            if !sec.len().is_multiple_of(stride) {
                return Err(KernelError::ExecFormat);
            }
            let count = sec.len() / stride;
            kmem::try_reserve(&mut entries, count)?;
            for i in 0..count {
                // Field by field: `hk_abi` does not make the struct `FromBytes`
                let at = i * stride;
                let crc: u64 = read_struct(sec, at + offset_of!(ModVersionInfo, crc))?;
                let name: [u8; MODULE_NAME_LEN] =
                    read_struct(sec, at + offset_of!(ModVersionInfo, name))?;
                let name = cstr_from_array(&name)?;
                entries.push((name.to_string(), crc as u32));
            }
        }
        Ok(Self { entries })
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn check(
        &self,
        sym: &str,
        kernel_crc: u32,
        ignore_modversions: bool,
    ) -> Result<(), KernelError> {
        if ignore_modversions {
            return Ok(());
        }
        if kernel_crc == 0 && self.entries.is_empty() {
            return Ok(());
        }
        if self.entries.is_empty() {
            // Module omitted __versions while kernel carries CRCs.
            return Err(KernelError::ExecFormat);
        }
        match self.entries.iter().find(|(n, _)| n == sym) {
            Some((_, expected)) if *expected == kernel_crc => Ok(()),
            Some((_, expected)) => {
                crate::printkln!(
                    "module: symbol '{}' CRC mismatch (module {:#010x} != kernel {:#010x})",
                    sym,
                    expected,
                    kernel_crc
                );
                Err(KernelError::ExecFormat)
            }
            None => {
                crate::printkln!("module: missing __versions entry for symbol '{}'", sym);
                Err(KernelError::ExecFormat)
            }
        }
    }
}

struct ParsedElf<'a> {
    shdrs: Vec<Elf64Shdr>,
    sym_bytes: &'a [u8],
    strtab: &'a [u8],
    sym_count: usize,
    this_mod_idx: usize,
    ksymtab_idx: Option<usize>,
    modinfo: ModInfo,
    versions: VersionTable,
}

struct ElfLayout {
    sec_region: Vec<RegionKind>,
    sec_offset: Vec<usize>,
    text_sz: usize,
    rodata_sz: usize,
    data_sz: usize,
    plt_off: usize,
    plt_cap: usize,
    got_off: usize,
    got_cap: usize,
}

fn parse_elf_sections(data: &[u8]) -> Result<ParsedElf<'_>, KernelError> {
    let ehdr: Elf64Ehdr = read_struct(data, 0)?;
    if ehdr.e_ident[0..4] != ELF_MAGIC
        || ehdr.e_ident[4] != ELFCLASS64
        || ehdr.e_ident[5] != ELFDATA2LSB
        || ehdr.e_type != ET_REL
        || ehdr.e_machine != CurrentArch::ELF_MACHINE
        || usize::from(ehdr.e_shentsize) != size_of::<Elf64Shdr>()
        || ehdr.e_shnum == 0
    {
        return Err(KernelError::ExecFormat);
    }

    let shnum = usize::from(ehdr.e_shnum);
    let shoff = usize::try_from(ehdr.e_shoff).map_err(|_| KernelError::ExecFormat)?;
    let mut shdrs = kmem::try_vec_with(shnum, || Elf64Shdr {
        sh_name: 0,
        sh_type: 0,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    })?;
    for (i, sh) in shdrs.iter_mut().enumerate() {
        let off = shoff
            .checked_add(i * size_of::<Elf64Shdr>())
            .ok_or(KernelError::ExecFormat)?;
        *sh = read_struct(data, off)?;
    }

    let shstrndx = usize::from(ehdr.e_shstrndx);
    if shstrndx >= shnum {
        return Err(KernelError::ExecFormat);
    }
    let shstrtab = section_bytes(data, &shdrs[shstrndx])?;

    let (mut symtab_idx, mut modinfo_sec, mut vers_sec) = (None, None, None);
    let (mut vers_ext_crc, mut vers_ext_name) = (None, None);
    let (mut this_mod_idx, mut ksymtab_idx) = (None, None);
    for (i, sh) in shdrs.iter().enumerate() {
        let name = cstr_at(shstrtab, sh.sh_name)?;
        if sh.sh_type == SHT_SYMTAB {
            symtab_idx = Some(i);
        }
        match name {
            ".modinfo" => modinfo_sec = Some(section_bytes(data, sh)?),
            "__versions" => vers_sec = Some(section_bytes(data, sh)?),
            "__versions_ext_crc" => vers_ext_crc = Some(section_bytes(data, sh)?),
            "__versions_ext_name" => vers_ext_name = Some(section_bytes(data, sh)?),
            ".gnu.linkonce.this_module" => this_mod_idx = Some(i),
            "__ksymtab" => ksymtab_idx = Some(i),
            _ => {}
        }
    }

    let symtab_idx = symtab_idx.ok_or(KernelError::ExecFormat)?;
    let this_mod_idx = this_mod_idx.ok_or(KernelError::ExecFormat)?;
    let symtab_sh = shdrs[symtab_idx];
    let strtab_idx = symtab_sh.sh_link as usize;
    if strtab_idx >= shnum || shdrs[strtab_idx].sh_type != SHT_STRTAB {
        return Err(KernelError::ExecFormat);
    }
    let sym_bytes = section_bytes(data, &symtab_sh)?;
    let strtab = section_bytes(data, &shdrs[strtab_idx])?;
    if !sym_bytes.len().is_multiple_of(size_of::<Elf64Sym>()) {
        return Err(KernelError::ExecFormat);
    }
    let sym_count = sym_bytes.len() / size_of::<Elf64Sym>();

    let modinfo = match modinfo_sec {
        Some(s) => parse_modinfo(s)?,
        None => ModInfo {
            name: None,
            vermagic: None,
        },
    };
    let versions = VersionTable::parse(vers_sec, vers_ext_crc, vers_ext_name)?;
    Ok(ParsedElf {
        shdrs,
        sym_bytes,
        strtab,
        sym_count,
        this_mod_idx,
        ksymtab_idx,
        modinfo,
        versions,
    })
}

fn check_module_vermagic(
    modinfo: &ModInfo,
    versions: &VersionTable,
    flags: u32,
    resolve_sym: &mut impl FnMut(&str) -> Option<ResolvedSymbol>,
) -> Result<(), KernelError> {
    let ignore_vermagic = flags & MODULE_INIT_IGNORE_VERMAGIC != 0;
    let ignore_modversions = flags & MODULE_INIT_IGNORE_MODVERSIONS != 0;
    let k_vermagic = kernel_vermagic();
    if !ignore_vermagic {
        let Some(ref m_vermagic) = modinfo.vermagic else {
            crate::printkln!("module: missing vermagic in .modinfo");
            return Err(KernelError::ExecFormat);
        };
        if !vermagic_matches(m_vermagic, &k_vermagic, !versions.is_empty()) {
            crate::printkln!(
                "module: vermagic '{}' disagrees with kernel '{}'",
                m_vermagic,
                k_vermagic
            );
            return Err(KernelError::ExecFormat);
        }
    }
    if let Some(layout_sym) = resolve_sym("module_layout") {
        versions.check("module_layout", layout_sym.crc, ignore_modversions)?;
    }
    Ok(())
}

fn layout_elf_regions(data: &[u8], shdrs: &[Elf64Shdr]) -> Result<ElfLayout, KernelError> {
    let shnum = shdrs.len();
    let mut sec_region = kmem::try_vec(shnum, RegionKind::None)?;
    let mut sec_offset = kmem::try_vec(shnum, 0usize)?;
    let (mut text_sz, mut rodata_sz, mut data_sz) = (0usize, 0usize, 0usize);

    for (i, sh) in shdrs.iter().enumerate() {
        let kind = classify_section(sh)?;
        sec_region[i] = kind;
        let sz = usize::try_from(sh.sh_size).map_err(|_| KernelError::ExecFormat)?;
        let align = usize::try_from(sh.sh_addralign).map_err(|_| KernelError::ExecFormat)?;
        let cursor = match kind {
            RegionKind::None => continue,
            RegionKind::Text => &mut text_sz,
            RegionKind::Rodata => &mut rodata_sz,
            RegionKind::Data => &mut data_sz,
        };
        let off = align_up(*cursor, align)?;
        sec_offset[i] = off;
        *cursor = off.checked_add(sz).ok_or(KernelError::ExecFormat)?;
    }

    let (mut plt_cap, mut got_cap) = (0usize, 0usize);
    for sh in shdrs {
        if sh.sh_type != SHT_RELA {
            continue;
        }
        let target = sh.sh_info as usize;
        if target >= shnum || sec_region[target] == RegionKind::None {
            continue;
        }
        let rbytes = section_bytes(data, sh)?;
        if !rbytes.len().is_multiple_of(size_of::<Elf64Rela>()) {
            return Err(KernelError::ExecFormat);
        }
        for idx in 0..(rbytes.len() / size_of::<Elf64Rela>()) {
            let rela: Elf64Rela = read_struct(rbytes, idx * size_of::<Elf64Rela>())?;
            let r_type = (rela.r_info & 0xffff_ffff) as u32;
            if CurrentArch::PLT_ENTRY_SIZE != 0 && CurrentArch::needs_plt_slot(r_type) {
                plt_cap = plt_cap.checked_add(1).ok_or(KernelError::ExecFormat)?;
            }
            if CurrentArch::needs_got_slot(r_type) {
                got_cap = got_cap.checked_add(1).ok_or(KernelError::ExecFormat)?;
            }
        }
    }

    let plt_off = if plt_cap > 0 {
        let off = align_up(text_sz, 8)?;
        let plt_bytes = plt_cap
            .checked_mul(CurrentArch::PLT_ENTRY_SIZE)
            .ok_or(KernelError::ExecFormat)?;
        text_sz = off.checked_add(plt_bytes).ok_or(KernelError::ExecFormat)?;
        off
    } else {
        0
    };
    let got_off = if got_cap > 0 {
        let off = align_up(rodata_sz, 8)?;
        let got_bytes = got_cap.checked_mul(8).ok_or(KernelError::ExecFormat)?;
        rodata_sz = off.checked_add(got_bytes).ok_or(KernelError::ExecFormat)?;
        off
    } else {
        0
    };

    Ok(ElfLayout {
        sec_region,
        sec_offset,
        text_sz,
        rodata_sz,
        data_sz,
        plt_off,
        plt_cap,
        got_off,
        got_cap,
    })
}

fn resolve_elf_symbols(
    parsed: &ParsedElf<'_>,
    sec_addr: &[u64],
    ignore_modversions: bool,
    resolve_sym: &mut impl FnMut(&str) -> Option<ResolvedSymbol>,
) -> Result<(Vec<u64>, Vec<Arc<Module>>), KernelError> {
    let shnum = parsed.shdrs.len();
    let mut sym_vals = kmem::try_vec(parsed.sym_count, 0u64)?;
    let mut deps: Vec<Arc<Module>> = Vec::new();
    for (i, slot) in sym_vals.iter_mut().enumerate().skip(1) {
        let sym: Elf64Sym = read_struct(parsed.sym_bytes, i * size_of::<Elf64Sym>())?;
        match sym.st_shndx {
            SHN_ABS => *slot = sym.st_value,
            SHN_COMMON => return Err(KernelError::ExecFormat),
            SHN_UNDEF => {
                let name = cstr_at(parsed.strtab, sym.st_name)?;
                if name.is_empty() {
                    continue;
                }
                let bind = sym.st_info >> 4;
                if let Some(resolved) = resolve_sym(name) {
                    parsed
                        .versions
                        .check(name, resolved.crc, ignore_modversions)?;
                    *slot = resolved.addr as u64;
                    if let Some(owner) = resolved.owner
                        && !deps.iter().any(|d| Arc::ptr_eq(d, &owner))
                    {
                        kmem::try_reserve(&mut deps, 1)?;
                        deps.push(owner);
                    }
                } else if bind == STB_WEAK {
                    *slot = 0;
                } else {
                    crate::printkln!("module: unknown symbol '{}'", name);
                    return Err(KernelError::NotFound);
                }
            }
            shndx if shndx < SHN_LORESERVE => {
                let idx = usize::from(shndx);
                if idx >= shnum {
                    return Err(KernelError::ExecFormat);
                }
                if sec_addr[idx] != 0 {
                    *slot = sec_addr[idx].wrapping_add(sym.st_value);
                }
            }
            _ => return Err(KernelError::ExecFormat),
        }
    }
    Ok((sym_vals, deps))
}

fn apply_elf_relocations(
    data: &[u8],
    shdrs: &[Elf64Shdr],
    layout: &ElfLayout,
    sec_addr: &[u64],
    sym_vals: &[u64],
    text_reg: Option<&ModRegion>,
    rodata_reg: Option<&ModRegion>,
) -> Result<(), KernelError> {
    let plt_ptr = match text_reg {
        Some(r) if layout.plt_cap > 0 => core::ptr::with_exposed_provenance_mut::<u8>(
            (r.base() + layout.plt_off as u64) as usize,
        ),
        _ => core::ptr::null_mut(),
    };
    let got_ptr = match rodata_reg {
        Some(r) if layout.got_cap > 0 => core::ptr::with_exposed_provenance_mut::<u8>(
            (r.base() + layout.got_off as u64) as usize,
        ),
        _ => core::ptr::null_mut(),
    };
    // SAFETY: `plt_ptr` / `got_ptr` point to reserved writable slices inside
    // `text_reg` / `rodata_reg` sized for `plt_cap` / `got_cap` entries.
    let mut plt = unsafe { ModulePlt::new(plt_ptr, layout.plt_cap) };
    // SAFETY: see above.
    let mut got = unsafe { ModulePlt::new(got_ptr, layout.got_cap) };

    for sh in shdrs {
        if sh.sh_type != SHT_RELA {
            continue;
        }
        let target = sh.sh_info as usize;
        if target >= shdrs.len() || layout.sec_region[target] == RegionKind::None {
            continue;
        }
        let target_base = sec_addr[target];
        let target_len = shdrs[target].sh_size;
        let rbytes = section_bytes(data, sh)?;
        if !rbytes.len().is_multiple_of(size_of::<Elf64Rela>()) {
            return Err(KernelError::ExecFormat);
        }
        for idx in 0..(rbytes.len() / size_of::<Elf64Rela>()) {
            let rela: Elf64Rela = read_struct(rbytes, idx * size_of::<Elf64Rela>())?;
            let r_sym = (rela.r_info >> 32) as usize;
            let r_type = (rela.r_info & 0xffff_ffff) as u32;
            if r_sym >= sym_vals.len() {
                return Err(KernelError::ExecFormat);
            }
            let width = CurrentArch::reloc_width(r_type);
            if width > 0 {
                let end_off = rela
                    .r_offset
                    .checked_add(width)
                    .ok_or(KernelError::ExecFormat)?;
                if end_off > target_len {
                    return Err(KernelError::ExecFormat);
                }
            }
            let loc = core::ptr::with_exposed_provenance_mut::<u8>(
                target_base.wrapping_add(rela.r_offset) as usize,
            );
            // SAFETY: `loc` lies inside the writable, allocated target section.
            unsafe {
                CurrentArch::apply_relocate_add(
                    loc,
                    r_type,
                    sym_vals[r_sym],
                    rela.r_addend,
                    &mut plt,
                    &mut got,
                )?;
            }
        }
    }
    Ok(())
}

/// The NUL-terminated string at address `addr`, if all of it, its NUL
/// included, lies in `bytes`, which start at address `base`
fn cstr_in(bytes: &[u8], base: u64, addr: u64) -> Option<&str> {
    let off = usize::try_from(addr.checked_sub(base)?).ok()?;
    let tail = bytes.get(off..)?;
    let s = CStr::from_bytes_until_nul(tail).ok()?;
    s.to_str().ok()
}

/// An exported symbol's name: a string inside one of the module's own
/// regions. A `__ksymtab` entry is the module's word alone, so its
/// name pointer is checked before anything reads through it.
fn export_name<'a>(name: *const u8, regs: &[Option<&'a ModRegion>]) -> Option<&'a str> {
    regs.iter().flatten().find_map(|r| {
        // SAFETY: the module is still being formed: none of its code
        // runs, and the loader writes nothing during this borrow
        let bytes = unsafe { r.as_slice() };
        cstr_in(bytes, r.base(), name.addr() as u64)
    })
}

fn extract_module_exports(
    shdrs: &[Elf64Shdr],
    sec_region: &[RegionKind],
    sec_addr: &[u64],
    ksymtab_idx: Option<usize>,
    regs: &[Option<&ModRegion>],
) -> Result<Vec<ExportedSym>, KernelError> {
    let mut exports = Vec::new();
    let Some(kidx) = ksymtab_idx else {
        return Ok(exports);
    };
    if sec_region[kidx] == RegionKind::None {
        return Ok(exports);
    }
    let ksz = usize::try_from(shdrs[kidx].sh_size).map_err(|_| KernelError::ExecFormat)?;
    let stride = size_of::<KernelSymbol>();
    if !ksz.is_multiple_of(stride) {
        return Err(KernelError::ExecFormat);
    }
    let count = ksz / stride;
    let kbase = sec_addr[kidx];
    kmem::try_reserve(&mut exports, count)?;
    for i in 0..count {
        let ptr = core::ptr::with_exposed_provenance::<KernelSymbol>(kbase as usize + i * stride);
        // SAFETY: relocated `__ksymtab` entry inside allocated module memory.
        let ks = unsafe { core::ptr::read_unaligned(ptr) };
        if ks.name.is_null() {
            continue;
        }
        let sym_name = export_name(ks.name, regs).ok_or(KernelError::ExecFormat)?;
        if !sym_name.is_empty() {
            exports.push(ExportedSym {
                name: sym_name.to_string(),
                addr: ks.addr as usize,
                crc: ks.crc,
            });
        }
    }
    Ok(exports)
}

/// Load, validate, relocate, and seal an ELF64 `ET_REL` module image.
///
/// `resolve_sym` resolves external symbols against kernel `__ksymtab` and
/// already-loaded modules.
#[inline(never)]
pub fn load_elf(
    data: &[u8],
    flags: u32,
    mut resolve_sym: impl FnMut(&str) -> Option<ResolvedSymbol>,
) -> Result<LoadedImage, KernelError> {
    let parsed = parse_elf_sections(data)?;
    check_module_vermagic(&parsed.modinfo, &parsed.versions, flags, &mut resolve_sym)?;
    let layout = layout_elf_regions(data, &parsed.shdrs)?;

    let mut text_reg = (layout.text_sz > 0)
        .then(|| ModRegion::alloc_zeroed(layout.text_sz))
        .transpose()?;
    let mut rodata_reg = (layout.rodata_sz > 0)
        .then(|| ModRegion::alloc_zeroed(layout.rodata_sz))
        .transpose()?;
    let mut data_reg = (layout.data_sz > 0)
        .then(|| ModRegion::alloc_zeroed(layout.data_sz))
        .transpose()?;

    // Compute final virtual base address of each SHF_ALLOC section and copy PROGBITS.
    let mut sec_addr = kmem::try_vec(parsed.shdrs.len(), 0u64)?;
    for (i, sh) in parsed.shdrs.iter().enumerate() {
        let kind = layout.sec_region[i];
        if kind == RegionKind::None || sh.sh_size == 0 {
            continue;
        }
        let reg = match kind {
            RegionKind::None => continue,
            RegionKind::Text => text_reg.as_mut(),
            RegionKind::Rodata => rodata_reg.as_mut(),
            RegionKind::Data => data_reg.as_mut(),
        };
        let Some(reg) = reg else {
            return Err(KernelError::ExecFormat);
        };
        let off = layout.sec_offset[i];
        sec_addr[i] = reg.base() + off as u64;
        if sh.sh_type != SHT_NOBITS {
            let src = section_bytes(data, sh)?;
            // SAFETY: region is freshly allocated RW and exclusively owned here.
            let dst = unsafe { reg.as_mut_slice() };
            dst[off..off + src.len()].copy_from_slice(src);
        }
    }

    let ignore_modversions = flags & MODULE_INIT_IGNORE_MODVERSIONS != 0;
    let (sym_vals, deps) =
        resolve_elf_symbols(&parsed, &sec_addr, ignore_modversions, &mut resolve_sym)?;
    apply_elf_relocations(
        data,
        &parsed.shdrs,
        &layout,
        &sec_addr,
        &sym_vals,
        text_reg.as_ref(),
        rodata_reg.as_ref(),
    )?;

    let this_mod_idx = parsed.this_mod_idx;
    if layout.sec_region[this_mod_idx] == RegionKind::None
        || (parsed.shdrs[this_mod_idx].sh_size as usize) < size_of::<ThisModule>()
    {
        return Err(KernelError::ExecFormat);
    }
    let this_mod_ptr =
        core::ptr::with_exposed_provenance::<ThisModule>(sec_addr[this_mod_idx] as usize);
    // SAFETY: `.gnu.linkonce.this_module` was copied, relocated, and bounds-checked above.
    let this_mod = unsafe { core::ptr::read_unaligned(this_mod_ptr) };
    let name = {
        let s = cstr_from_array(&this_mod.name)?;
        if !s.is_empty() {
            s.to_string()
        } else if let Some(n) = parsed.modinfo.name {
            n
        } else {
            return Err(KernelError::ExecFormat);
        }
    };

    let exports = extract_module_exports(
        &parsed.shdrs,
        &layout.sec_region,
        &sec_addr,
        parsed.ksymtab_idx,
        &[text_reg.as_ref(), rodata_reg.as_ref(), data_reg.as_ref()],
    )?;

    if let Some(ref mut r) = rodata_reg {
        r.seal_ro()?;
    }
    if let Some(ref mut r) = text_reg {
        r.seal_rox()?;
    }

    Ok(LoadedImage {
        name,
        mem: ModMemory {
            text: text_reg,
            rodata: rodata_reg,
            data: data_reg,
        },
        init_fn: this_mod.init,
        exit_fn: this_mod.exit,
        deps,
        exports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cstr_in_stays_inside_the_region() {
        let bytes = b"ab\0cd\0ef";
        assert_eq!(cstr_in(bytes, 0x1000, 0x1000), Some("ab"));
        assert_eq!(cstr_in(bytes, 0x1000, 0x1003), Some("cd"));
        assert_eq!(cstr_in(bytes, 0x1000, 0x1002), Some(""));
        // no NUL before the region's end
        assert_eq!(cstr_in(bytes, 0x1000, 0x1006), None);
        // below, at the end and past it
        assert_eq!(cstr_in(bytes, 0x1000, 0xfff), None);
        assert_eq!(cstr_in(bytes, 0x1000, 0x1008), None);
        assert_eq!(cstr_in(bytes, 0x1000, u64::MAX), None);
        assert_eq!(cstr_in(b"\xff\0", 0, 0), None);
    }

    #[test]
    fn modinfo_and_vermagic_parsing() {
        let raw = b"name=ext4\0license=MIT\0vermagic=6.12.0-hk SMP x86_64\0depends=jbd2,mbcache\0";
        let mi = parse_modinfo(raw).unwrap();
        assert_eq!(mi.name.as_deref(), Some("ext4"));
        assert_eq!(mi.vermagic.as_deref(), Some("6.12.0-hk SMP x86_64"));

        assert!(vermagic_matches(
            "6.12.0-hk SMP x86_64",
            "6.12.0-hk SMP x86_64",
            false
        ));
        assert!(!vermagic_matches(
            "6.12.1-hk SMP x86_64",
            "6.12.0-hk SMP x86_64",
            false
        ));
        assert!(vermagic_matches(
            "6.12.1-hk SMP x86_64",
            "6.12.0-hk SMP x86_64",
            true
        ));
        assert!(!vermagic_matches(
            "6.12.0-hk SMP aarch64",
            "6.12.0-hk SMP x86_64",
            true
        ));
    }

    #[test]
    fn rwx_section_rejected() {
        let wx = Elf64Shdr {
            sh_name: 0,
            sh_type: 1,
            sh_flags: SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 16,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        };
        assert_eq!(classify_section(&wx), Err(KernelError::ExecFormat));
    }
}
