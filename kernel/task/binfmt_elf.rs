//! ELF64 executable parser and loader
//!
//! Validates and loads the headers and segments of an execve'd file,
//! following Linux fs/binfmt_elf.c (load_elf_binary,
//! load_elf_phdrs): any user can exec a crafted file, so every offset
//! and size is bounds- and overflow-checked and the parser never
//! panics. Errors carry Linux's errno (ENOEXEC for a file that is not
//! a loadable ELF or whose header table is cut short, EIO for an
//! interpreter path past the end of the file, EINVAL for segments that
//! cannot be mapped).
//!
//! The file is read through an [`ElfSource`], only where needed and in
//! bounded pieces (Linux elf_read): the ELF header, the program header
//! table (one page at most), a PT_INTERP path (PATH_MAX at most), a
//! PT_DYNAMIC table (`MAX_DYNAMIC` at most) and the RELA table in
//! chunks. The segments themselves are read page by page straight into
//! the user frames at exec, never as a whole-image copy.

use super::exec::{FileImage, anon_vma, map_frame, user_frame};
use crate::arch::phys_to_virt;
use crate::arch::uapi::{ELF_ARCH, R_RELATIVE};
use crate::fs::FileRef;
use crate::mm::pgtable::PgTables;
use crate::mm::{
    Mm, MmLayout, PAGE_MASK, PAGE_SIZE, Prot, STACK_TOP, offset_in_page, page_align_down,
};
use crate::util::elf::{
    DT_NULL, DT_RELA, DT_RELAENT, DT_RELASZ, EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, ELFMAG,
    ET_DYN, ET_EXEC, Elf64Dyn, Elf64Ehdr, Elf64Phdr, Elf64Rela, PF_R, PF_W, PF_X, PT_DYNAMIC,
    PT_INTERP, PT_LOAD, elf64_r_type,
};
use crate::util::error::{KernelError, KernelResult};
use crate::util::pod::FromBytes;
use alloc::vec::Vec;
use core::mem::size_of;

/// Where an ELF image is read from: an open file at exec, bytes in the
/// unit tests
pub trait ElfSource {
    /// The `len` bytes at offset `off`, or None if the image ends first
    fn read_at(&self, off: u64, len: usize) -> Option<Vec<u8>>;
}

impl ElfSource for [u8] {
    fn read_at(&self, off: u64, len: usize) -> Option<Vec<u8>> {
        let off = usize::try_from(off).ok()?;
        self.get(off..off.checked_add(len)?).map(|b| b.to_vec())
    }
}

/// Sizes of the on-disk structures
const PHDR_SIZE: usize = size_of::<Elf64Phdr>();
const RELA_SIZE: usize = size_of::<Elf64Rela>();
const DYN_SIZE: usize = size_of::<Elf64Dyn>();

/// Linux load_elf_phdrs: the header table fits in one ELF_MIN_ALIGN page
const MAX_PHDRS_SIZE: usize = 4096;

/// Linux: an interpreter path is at most PATH_MAX and at least 2 bytes
use crate::fs::uapi::PATH_MAX;

/// Largest PT_DYNAMIC table read (a larger one yields no relocations)
const MAX_DYNAMIC: usize = 64 * 1024;

/// RELA entries read at a time
const RELA_CHUNK: usize = 170;

/// Segment flags
#[derive(Debug, Clone, Copy)]
pub struct SegmentFlags {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl SegmentFlags {
    fn from_elf_flags(flags: u32) -> Self {
        Self {
            execute: flags & PF_X != 0,
            write: flags & PF_W != 0,
            read: flags & PF_R != 0,
        }
    }
}

/// A loadable ELF segment
pub struct ElfSegment {
    /// Virtual address to load at (before the PIE base)
    pub vaddr: u64,
    /// Size in memory (may be larger than file size for BSS)
    pub mem_size: usize,
    /// Size in file (never more than `mem_size`)
    pub file_size: usize,
    /// Segment flags (R/W/X)
    pub flags: SegmentFlags,
    /// Offset in file
    pub offset: u64,
}

impl ElfSegment {
    /// The pages of the segment loaded `base` higher that a private
    /// mapping of the file can supply (Linux elf_map): those wholly
    /// within its file part, from `from` on (a page shared with the
    /// previous segment stays with it): (start, end, file offset of
    /// start). None if there are none, or if the file offset is not
    /// congruent with the address (no mmap of it is possible); the
    /// partial last page and the bss are loaded otherwise.
    fn file_pages(&self, base: u64, from: u64) -> Option<(u64, u64, u64)> {
        let start = self.vaddr.checked_add(base)?;
        if offset_in_page(start) != offset_in_page(self.offset) {
            return None;
        }
        let lo = page_align_down(start).max(from);
        let hi = page_align_down(start.checked_add(self.file_size as u64)?);
        if lo >= hi {
            return None;
        }
        // lo is below start by under a page, or above it (a first page
        // the previous segment owns)
        let off = if lo <= start {
            self.offset.checked_sub(start - lo)?
        } else {
            self.offset.checked_add(lo - start)?
        };
        Some((lo, hi, off))
    }

    /// The file bytes that land in the user page at `page` when the
    /// segment is loaded `base` higher: (offset in the page, offset in
    /// the file, length), clamped to the page, the segment's file part
    /// and the file actually read (`file_len`); None if none do
    fn page_fill(&self, base: u64, page: u64, file_len: usize) -> Option<(usize, usize, usize)> {
        let start = self.vaddr.checked_add(base)?;
        if page.checked_add(PAGE_SIZE)? <= start {
            return None;
        }
        let dst = start.saturating_sub(page);
        let rel = page.saturating_sub(start);
        if rel >= self.file_size as u64 {
            return None;
        }
        let src = usize::try_from(self.offset.checked_add(rel)?).ok()?;
        if src >= file_len {
            return None;
        }
        let len = ((PAGE_SIZE - dst) as usize)
            .min(self.file_size - rel as usize)
            .min(file_len - src);
        Some((dst as usize, src, len))
    }
}

/// A relocation entry (RELATIVE type only for PIE)
#[derive(Debug, Clone, Copy)]
struct ElfRelocation {
    /// Offset where to apply the relocation (relative to base)
    offset: u64,
    /// Addend to add to base address
    addend: i64,
}

/// Parsed ELF executable
pub struct ElfExecutable {
    /// Entry point virtual address (relative to base for PIE)
    pub entry: u64,
    /// Loadable segments
    pub segments: Vec<ElfSegment>,
    /// True if this is a PIE (position-independent executable)
    /// When true, a base address must be added to all virtual addresses
    pub is_pie: bool,
    /// File range of the RELA table of a PIE (applied at load,
    /// `for_each_relocation`)
    pub rela: Option<(u64, u64)>,
    /// Virtual address of the program headers (AT_PHDR, before the PIE
    /// base is added; 0 if no loaded segment holds them)
    pub phdr: u64,
    /// Program header entry size and count (AT_PHENT, AT_PHNUM)
    pub phent: u64,
    pub phnum: u64,
    /// Largest power-of-two PT_LOAD alignment (the PIE base is aligned
    /// to it; Linux maximum_alignment ignores invalid ones)
    pub align: u64,
    /// Requested program interpreter (PT_INTERP), without the NUL
    pub interp: Option<Vec<u8>>,
}

/// ELF parsing error, by the errno Linux returns
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// Not a loadable ELF for this machine (ENOEXEC)
    NotExecutable,
    /// The interpreter path extends past the end of the file (EIO,
    /// Linux elf_read)
    Truncated,
    /// A segment cannot be mapped (EINVAL)
    BadSegment,
}

impl From<ElfError> for KernelError {
    fn from(e: ElfError) -> Self {
        match e {
            ElfError::NotExecutable => KernelError::ExecFormat,
            ElfError::Truncated => KernelError::Io,
            ElfError::BadSegment => KernelError::InvalidArgument,
        }
    }
}

/// `len` bytes at `off`, or Truncated
fn bytes<S: ElfSource + ?Sized>(src: &S, off: u64, len: usize) -> Result<Vec<u8>, ElfError> {
    src.read_at(off, len).ok_or(ElfError::Truncated)
}

/// The ELF header: (is_pie, entry, phoff, phnum)
fn ehdr<S: ElfSource + ?Sized>(src: &S) -> Result<(bool, u64, u64, usize), ElfError> {
    // Linux reads a zero-padded buffer: a short file just fails the checks
    let h = src
        .read_at(0, size_of::<Elf64Ehdr>())
        .and_then(|b| Elf64Ehdr::read_from(&b))
        .ok_or(ElfError::NotExecutable)?;
    if h.e_ident[..4] != ELFMAG
        || h.e_ident[EI_CLASS] != ELFCLASS64
        || h.e_ident[EI_DATA] != ELFDATA2LSB
    {
        return Err(ElfError::NotExecutable);
    }
    let is_pie = match h.e_type {
        ET_EXEC => false,
        ET_DYN => true,
        _ => return Err(ElfError::NotExecutable),
    };
    if h.e_machine != ELF_ARCH {
        return Err(ElfError::NotExecutable);
    }
    // load_elf_phdrs: exact entry size, a non-empty table of at most a page
    let phnum = usize::from(h.e_phnum);
    let size = phnum * PHDR_SIZE;
    if usize::from(h.e_phentsize) != PHDR_SIZE || size == 0 || size > MAX_PHDRS_SIZE {
        return Err(ElfError::NotExecutable);
    }
    Ok((is_pie, h.e_entry, h.e_phoff, phnum))
}

/// A PT_LOAD segment Linux could map: memory size covers the file
/// part, no address overflow, file offset congruent to the address
fn load_segment(p: &Elf64Phdr) -> Result<ElfSegment, ElfError> {
    if p.p_vaddr.checked_add(p.p_memsz).is_none() || p.p_offset.checked_add(p.p_filesz).is_none() {
        return Err(ElfError::BadSegment);
    }
    if p.p_filesz > p.p_memsz
        || (p.p_filesz > 0 && !(p.p_vaddr ^ p.p_offset).is_multiple_of(PAGE_SIZE))
    {
        return Err(ElfError::BadSegment);
    }
    Ok(ElfSegment {
        vaddr: p.p_vaddr,
        mem_size: usize::try_from(p.p_memsz).map_err(|_| ElfError::BadSegment)?,
        file_size: usize::try_from(p.p_filesz).map_err(|_| ElfError::BadSegment)?,
        flags: SegmentFlags::from_elf_flags(p.p_flags),
        offset: p.p_offset,
    })
}

/// PT_INTERP: a NUL-terminated path of 2..=PATH_MAX bytes in the file
fn interp<S: ElfSource + ?Sized>(src: &S, p: &Elf64Phdr) -> Result<Vec<u8>, ElfError> {
    let len = usize::try_from(p.p_filesz).map_err(|_| ElfError::NotExecutable)?;
    if !(2..=PATH_MAX).contains(&len) {
        return Err(ElfError::NotExecutable);
    }
    let b = bytes(src, p.p_offset, len)?;
    if b[len - 1] != 0 {
        return Err(ElfError::NotExecutable);
    }
    Ok(b[..len - 1].to_vec())
}

/// File offset of virtual address `va` within a loaded segment's file part
fn file_offset(segs: &[ElfSegment], va: u64) -> Option<u64> {
    segs.iter().find_map(|s| {
        let rel = va.checked_sub(s.vaddr)?;
        (rel < s.file_size as u64).then(|| s.offset + rel)
    })
}

/// File range of a PIE's own DT_RELA table; a malformed (or too large)
/// dynamic table yields none, never an out-of-bounds read
fn rela_table<S: ElfSource + ?Sized>(
    src: &S,
    segs: &[ElfSegment],
    dynamic: &Elf64Phdr,
) -> Option<(u64, u64)> {
    let len = usize::try_from(dynamic.p_filesz)
        .ok()
        .filter(|&l| l <= MAX_DYNAMIC)?;
    let dynb = bytes(src, dynamic.p_offset, len).ok()?;
    let (mut rela, mut relasz, mut relaent) = (None, 0u64, RELA_SIZE as u64);
    for d in dynb
        .as_chunks::<DYN_SIZE>()
        .0
        .iter()
        .filter_map(|b| Elf64Dyn::read_from(b))
    {
        match d.d_tag {
            DT_NULL => break,
            DT_RELA => rela = Some(d.d_val),
            DT_RELASZ => relasz = d.d_val,
            DT_RELAENT => relaent = d.d_val,
            _ => {}
        }
    }
    if relaent != RELA_SIZE as u64 {
        return None;
    }
    let off = file_offset(segs, rela?)?;
    let len = relasz - relasz % RELA_SIZE as u64;
    off.checked_add(len)?;
    (len > 0).then_some((off, len))
}

impl ElfExecutable {
    /// Parse and validate an ELF64 executable
    pub fn parse<S: ElfSource + ?Sized>(src: &S) -> Result<Self, ElfError> {
        let (is_pie, entry, phoff, phnum) = ehdr(src)?;
        // Linux load_elf_phdrs fails quietly: a short table is ENOEXEC
        let table = bytes(src, phoff, phnum * PHDR_SIZE).map_err(|_| ElfError::NotExecutable)?;
        let phdrs: Vec<Elf64Phdr> = table
            .as_chunks::<PHDR_SIZE>()
            .0
            .iter()
            .filter_map(|b| Elf64Phdr::read_from(b))
            .collect();

        let mut segments = Vec::new();
        let (mut phdr, mut align) = (0u64, PAGE_SIZE);
        let mut interp_path = None;
        let mut dynamic = None;
        for p in &phdrs {
            match p.p_type {
                PT_LOAD => {
                    let seg = load_segment(p)?;
                    if p.p_align.is_power_of_two() {
                        align = align.max(p.p_align);
                    }
                    // AT_PHDR: where the header table's file bytes load
                    if (p.p_offset..p.p_offset + p.p_filesz).contains(&phoff) {
                        phdr = p.p_vaddr + (phoff - p.p_offset);
                    }
                    if seg.mem_size > 0 {
                        segments.push(seg);
                    }
                }
                PT_INTERP if interp_path.is_none() => interp_path = Some(interp(src, p)?),
                PT_DYNAMIC => dynamic = Some(p),
                _ => {}
            }
        }
        if segments.is_empty() {
            return Err(ElfError::NotExecutable);
        }

        let rela = match dynamic {
            Some(d) if is_pie => rela_table(src, &segments, d),
            _ => None,
        };

        Ok(Self {
            entry,
            segments,
            is_pie,
            rela,
            phdr,
            phent: PHDR_SIZE as u64,
            phnum: phnum as u64,
            align,
            interp: interp_path,
        })
    }

    /// Each R_*_RELATIVE relocation of the RELA table, read from `src`
    /// a chunk at a time (no copy of the table); a table cut short by
    /// the end of the file stops there
    fn for_each_relocation<S: ElfSource + ?Sized>(
        &self,
        src: &S,
        f: &mut dyn FnMut(ElfRelocation),
    ) {
        let Some((mut off, len)) = self.rela else {
            return;
        };
        let end = off + len;
        while off < end {
            let n = ((end - off) as usize).min(RELA_CHUNK * RELA_SIZE);
            let Some(chunk) = src.read_at(off, n) else {
                return;
            };
            for r in chunk
                .as_chunks::<RELA_SIZE>()
                .0
                .iter()
                .filter_map(|b| Elf64Rela::read_from(b))
            {
                if elf64_r_type(r.r_info) == R_RELATIVE {
                    f(ElfRelocation {
                        offset: r.r_offset,
                        addend: r.r_addend,
                    });
                }
            }
            off += n as u64;
        }
    }
}

/// Every PT_LOAD segment and the entry point must land in mappable
/// user space: past TASK_SIZE (or overflowing) is EINVAL (Linux
/// BAD_ADDR), below mmap_min_addr EPERM (security_mmap_addr), on the
/// stack at or above `stack_bottom` EEXIST (Linux maps the stack first
/// and an image over it fails its MAP_FIXED_NOREPLACE, after the point
/// of no return; hk refuses it before)
pub(super) fn check_segments(
    elf: &ElfExecutable,
    base: u64,
    stack_bottom: u64,
    lazy: bool,
) -> KernelResult<()> {
    for seg in &elf.segments {
        let va = seg
            .vaddr
            .checked_add(base)
            .ok_or(KernelError::InvalidArgument)?;
        let end = va
            .checked_add(seg.mem_size as u64)
            .ok_or(KernelError::InvalidArgument)?;
        if end > crate::mm::TASK_SIZE {
            return Err(KernelError::InvalidArgument);
        }
        let start = page_align_down(va);
        crate::mm::check_fixed(start, end - start)?;
        if seg.mem_size > 0 && end > stack_bottom {
            return Err(KernelError::AlreadyExists);
        }
    }
    if elf
        .entry
        .checked_add(base)
        .is_none_or(|e| e >= crate::mm::TASK_SIZE)
    {
        return Err(KernelError::InvalidArgument);
    }
    // Eagerly populated pages (all pages when not lazy, or non-file-backed
    // BSS/edge pages when lazy) must fit in free memory up front so huge
    // unmapped BSS segments fail with ENOMEM before exhausting frames.
    let pages: u64 = image_spans(elf, base)
        .iter()
        .map(|sp| {
            let total = (sp.end - sp.start) / PAGE_SIZE;
            let file_pages = if lazy {
                span_file(elf, base, sp)
                    .map(|(a, b, _)| (b - a) / PAGE_SIZE)
                    .unwrap_or(0)
            } else {
                0
            };
            total.saturating_sub(file_pages) + 1
        })
        .sum();
    if pages > crate::FRAME_ALLOCATOR.free_frames() as u64 {
        return Err(KernelError::OutOfMemory);
    }
    Ok(())
}

/// Code and data bounds of an image loaded `base` higher (Linux
/// load_elf_binary): code spans the executable segments' file bytes;
/// data runs from the highest segment start to the highest file end
pub(super) fn image_layout(elf: &ElfExecutable, base: u64) -> MmLayout {
    let mut l = MmLayout {
        start_code: u64::MAX,
        ..MmLayout::default()
    };
    for seg in &elf.segments {
        let end = seg.vaddr + seg.file_size as u64;
        if seg.flags.execute {
            l.start_code = l.start_code.min(seg.vaddr);
            l.end_code = l.end_code.max(end);
        }
        l.start_data = l.start_data.max(seg.vaddr);
        l.end_data = l.end_data.max(end);
    }
    if l.start_code == u64::MAX {
        l.start_code = 0;
    }
    for x in [
        &mut l.start_code,
        &mut l.end_code,
        &mut l.start_data,
        &mut l.end_data,
    ] {
        *x += base;
    }
    l
}

/// VMAs of a freshly loaded image: one private anonymous VMA per
/// PT_LOAD segment (pages already populated) and the stack
/// (growsdown), so mprotect/munmap/brk and /proc/<pid>/maps see them
pub(super) fn image_vmas(
    elf: &ElfExecutable,
    base: u64,
    stack_bottom: u64,
    file: Option<&FileRef>,
) -> Vec<crate::mm::Vma> {
    use crate::mm::VmFlags;
    let mut vmas = segment_vmas(elf, base, file);
    let stack =
        anon_vma(stack_bottom, STACK_TOP, Prot::READ | Prot::WRITE).with_flags(VmFlags::GROWSDOWN);
    vmas.push(stack);
    vmas
}

/// A run of pages of a loaded image that one PT_LOAD segment owns
/// (`seg`, its index in `elf.segments`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    start: u64,
    end: u64,
    seg: usize,
}

/// The page-aligned [start, end) of segment `seg` loaded `base` higher;
/// None past u64 (check_segments rules that out for a loaded image)
fn seg_pages(seg: &ElfSegment, base: u64) -> Option<(u64, u64)> {
    let start = seg.vaddr.checked_add(base)?;
    let end = start
        .checked_add(seg.mem_size as u64)?
        .checked_next_multiple_of(PAGE_SIZE)?;
    Some((page_align_down(start), end))
}

/// The pages of `elf` loaded at `base`, sorted and disjoint, each owned
/// by the last segment in file order that covers it: Linux
/// load_elf_binary maps every PT_LOAD in file order, each MAP_FIXED
/// over what the earlier ones mapped, so the segments may come in any
/// order and overlap (a page shared by two adjacent segments is the
/// later one's)
fn image_spans(elf: &ElfExecutable, base: u64) -> Vec<Span> {
    let mut spans: Vec<Span> = Vec::new();
    for (k, seg) in elf.segments.iter().enumerate() {
        if seg.mem_size == 0 {
            continue;
        }
        let Some((start, end)) = seg_pages(seg, base) else {
            continue;
        };
        let mut next = Vec::with_capacity(spans.len() + 2);
        for sp in spans {
            if sp.end <= start || end <= sp.start {
                next.push(sp);
                continue;
            }
            if sp.start < start {
                next.push(Span { end: start, ..sp });
            }
            if end < sp.end {
                next.push(Span { start: end, ..sp });
            }
        }
        next.push(Span { start, end, seg: k });
        spans = next;
    }
    // Few ELF PT_LOAD segments (typically 2-4); insertion sort avoids
    // `small_sort_general::<Span>` (~1.2 KiB stack scratch).
    for i in 1..spans.len() {
        let mut j = i;
        while j > 0 && spans[j - 1].start > spans[j].start {
            spans.swap(j - 1, j);
            j -= 1;
        }
    }
    spans
}

/// The part of `sp` a private mapping of the file supplies (Linux
/// elf_map): its segment's whole file pages within it, as (start, end,
/// file offset of start)
fn span_file(elf: &ElfExecutable, base: u64, sp: &Span) -> Option<(u64, u64, u64)> {
    let (lo, hi, off) = elf.segments[sp.seg].file_pages(base, 0)?;
    let (a, b) = (lo.max(sp.start), hi.min(sp.end));
    (a < b).then(|| (a, b, off + (a - lo)))
}

/// mmap protection of a segment
fn seg_prot(f: &SegmentFlags) -> Prot {
    let mut prot = Prot::NONE;
    if f.read {
        prot |= Prot::READ;
    }
    if f.write {
        prot |= Prot::WRITE;
    }
    if f.execute {
        prot |= Prot::EXEC;
    }
    prot
}

/// The VMAs of `elf` loaded at `base`, one per span; with `file` (the
/// image mapped from the page cache) a span's whole file pages are a
/// private file VMA, the rest (a partial page, the bss) anonymous ones
/// around it. They cover exactly the pages `load_elf_segments` maps.
pub(super) fn segment_vmas(
    elf: &ElfExecutable,
    base: u64,
    file: Option<&FileRef>,
) -> Vec<crate::mm::Vma> {
    use crate::mm::{VmFlags, Vma};
    let mut vmas: Vec<Vma> = Vec::new();
    for sp in image_spans(elf, base) {
        let prot = seg_prot(&elf.segments[sp.seg].flags);
        match file.zip(span_file(elf, base, &sp)) {
            Some((f, (a, b, off))) => {
                if sp.start < a {
                    vmas.push(anon_vma(sp.start, a, prot));
                }
                vmas.push(Vma::new_file(a, b, prot, VmFlags::empty(), f.clone(), off));
                if b < sp.end {
                    vmas.push(anon_vma(b, sp.end, prot));
                }
            }
            None => vmas.push(anon_vma(sp.start, sp.end, prot)),
        }
    }
    vmas
}

/// The page-aligned [lo, hi) of `elf`'s loaded segments (before any
/// load bias); None for an image without one or a span past u64
fn image_span(elf: &ElfExecutable) -> Option<(u64, u64)> {
    let segs = elf.segments.iter().filter(|s| s.mem_size > 0);
    let lo = segs.clone().map(|s| s.vaddr).min()? & PAGE_MASK;
    let hi = segs
        .map(|s| s.vaddr.checked_add(s.mem_size as u64))
        .try_fold(0u64, |m, e| e.map(|e| m.max(e)))?
        .checked_next_multiple_of(PAGE_SIZE)?;
    Some((lo, hi))
}

/// Where a program interpreter goes (Linux load_elf_interp): the first
/// free area below mmap_base big enough for all its segments, at their
/// alignment, and below the program's own image if that is in the way;
/// ENOMEM if there is no such room. An ET_EXEC interpreter goes at its
/// link address, EINVAL if that overlaps the program or the stack area
/// (Linux would map it over them).
pub(super) fn interp_base(
    interp: &ElfExecutable,
    prog: &ElfExecutable,
    prog_base: u64,
) -> KernelResult<u64> {
    let (lo, hi) = image_span(interp).ok_or(KernelError::ExecFormat)?;
    let (plo, phi) = image_span(prog).ok_or(KernelError::ExecFormat)?;
    let (plo, phi) = (plo + prog_base, phi + prog_base);
    let top = crate::mm::mmap_base();
    let overlaps = |a: u64, b: u64| a < phi && plo < b;
    if !interp.is_pie {
        if overlaps(lo, hi) || hi > top {
            return Err(KernelError::InvalidArgument);
        }
        return Ok(0);
    }
    let align = interp.align.max(PAGE_SIZE);
    // The highest bias, a multiple of the alignment (so every segment
    // keeps its offset modulo p_align), with the image ending at or
    // below `limit`
    let below = |limit: u64| limit.checked_sub(hi).map(|b| b & !(align - 1));
    let mut bias = below(top).ok_or(KernelError::OutOfMemory)?;
    if overlaps(lo + bias, hi + bias) {
        bias = below(plo).ok_or(KernelError::OutOfMemory)?;
    }
    // Keep clear of the lowest pages (mmap_min_addr)
    if lo + bias < PAGE_SIZE * 16 {
        return Err(KernelError::OutOfMemory);
    }
    Ok(bias)
}

/// Load ELF segments into a page table: every page of every span
/// (`image_spans`), but for those a file mapping supplies when `lazy`
/// (`span_file`), so the VMAs of `segment_vmas` cover each page mapped
///
/// Returns the end address of the highest loaded segment (for setting brk).
pub(super) fn load_elf_segments(
    elf: &ElfExecutable,
    image: &FileImage<'_>,
    mm: &Mm,
    tables: PgTables<'_>,
    base_addr: u64,
    lazy: bool,
) -> KernelResult<u64> {
    for sp in image_spans(elf, base_addr) {
        let seg = &elf.segments[sp.seg];
        let file = if lazy {
            span_file(elf, base_addr, &sp)
        } else {
            None
        };
        let mut prot = Prot::READ;
        if seg.flags.write {
            prot |= Prot::WRITE;
        }
        if seg.flags.execute {
            prot |= Prot::EXEC;
        }
        let mut va = sp.start;
        while va < sp.end {
            if !file.is_some_and(|(a, b, _)| (a..b).contains(&va)) {
                let frame = fill_page(elf, image, base_addr, va)?;
                // The kernel wrote it: code reaches the instruction
                // caches (arm64; Linux __sync_icache_dcache)
                crate::arch::paging::sync_page(frame.phys_u64(), seg.flags.execute);
                map_frame(mm, tables, va, frame, prot)?;
            }
            va += PAGE_SIZE;
        }
    }
    // The highest segment end (Linux elf_brk); check_segments bounded
    // each below TASK_SIZE
    Ok(elf
        .segments
        .iter()
        .filter_map(|s| {
            s.vaddr
                .checked_add(base_addr)?
                .checked_add(s.mem_size as u64)
        })
        .max()
        .unwrap_or(0))
}

/// A new frame for user page `va` of the image: zeroed, then the file
/// bytes of every segment over it, in file order (each page and file
/// range bounds-checked by elf::ElfSegment::page_fill), read straight
/// into it. For the congruent offsets linkers produce this is what the
/// owning segment's file page holds (Linux maps the file instead).
fn fill_page(
    elf: &ElfExecutable,
    image: &FileImage<'_>,
    base: u64,
    va: u64,
) -> KernelResult<crate::mm::alloc::folio::OwnedFrame> {
    let mut frame = user_frame()?;
    let page = frame.as_bytes_mut();
    page.fill(0);
    let size = usize::try_from(image.size).unwrap_or(usize::MAX);
    for seg in &elf.segments {
        let covers =
            seg.mem_size > 0 && seg_pages(seg, base).is_some_and(|(lo, hi)| (lo..hi).contains(&va));
        if !covers {
            continue;
        }
        if let Some((dst, src, len)) = seg.page_fill(base, va, size) {
            image.read_into(&mut page[dst..dst + len], src as u64)?;
        }
    }
    Ok(frame)
}

/// Apply ELF relocations for PIE binaries
pub(super) fn apply_relocations(
    elf: &ElfExecutable,
    image: &FileImage<'_>,
    base_addr: u64,
    tables: PgTables<'_>,
) {
    elf.for_each_relocation(image, &mut |reloc| {
        // The 8-byte store must stay inside one user page of the image:
        // an unaligned or wrapping offset from a crafted file is skipped
        let Some(target_vaddr) = base_addr.checked_add(reloc.offset) else {
            return;
        };
        if !target_vaddr.is_multiple_of(8) || target_vaddr >= crate::mm::TASK_SIZE {
            return;
        }
        let value = (base_addr as i64).wrapping_add(reloc.addend) as u64;

        if let Some(phys) = tables.translate(target_vaddr) {
            // SAFETY: `target_vaddr` is 8-byte aligned and translated to a
            // newly allocated page owned exclusively by the not-yet-running
            // exec address space.
            unsafe {
                let ptr = phys_to_virt(phys).cast::<u64>();
                core::ptr::write_volatile(ptr, value);
            }
            // Text relocations land in code
            crate::arch::paging::sync_icache(phys, 8);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal valid ET_EXEC: header, one phdr, one PT_LOAD of the file
    fn exe() -> Vec<u8> {
        let mut f = alloc::vec![0u8; 0x2000];
        f[..4].copy_from_slice(&ELFMAG);
        f[4] = ELFCLASS64;
        f[5] = ELFDATA2LSB;
        f[6] = 1;
        f[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        f[18..20].copy_from_slice(&ELF_ARCH.to_le_bytes());
        f[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
        f[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        f[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        f[56..58].copy_from_slice(&1u16.to_le_bytes());
        set_phdr(&mut f, 0, PT_LOAD, [0, 0x400000, 0x2000, 0x3000, 0x1000]);
        f
    }

    /// Program header `i`: [offset, vaddr, filesz, memsz, align]
    fn set_phdr(f: &mut [u8], i: usize, kind: u32, v: [u64; 5]) {
        let p = 64 + i * PHDR_SIZE;
        f[p..p + 4].copy_from_slice(&kind.to_le_bytes());
        f[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
        for (j, field) in [8, 16, 32, 40, 48].into_iter().enumerate() {
            f[p + field..p + field + 8].copy_from_slice(&v[j].to_le_bytes());
        }
    }

    fn relocs(e: &ElfExecutable, f: &[u8]) -> Vec<ElfRelocation> {
        let mut v = Vec::new();
        e.for_each_relocation(f, &mut |r| v.push(r));
        v
    }

    fn err(f: &[u8]) -> Option<ElfError> {
        ElfExecutable::parse(f).err()
    }

    #[test]
    fn valid_exec() {
        let e = ElfExecutable::parse(&exe()[..]).unwrap();
        assert_eq!(e.segments.len(), 1);
        assert_eq!(e.phdr, 0x400040);
        assert!(!e.is_pie);
    }

    #[test]
    fn short_and_foreign_files_are_enoexec() {
        let f = exe();
        for n in [0, 3, 4, 20, 63] {
            assert_eq!(err(&f[..n]), Some(ElfError::NotExecutable), "len {n}");
        }
        for (i, v) in [(0, 0u8), (4, 1), (5, 2), (16, 1), (18, 3)] {
            let mut g = f.clone();
            g[i] = v;
            assert_eq!(err(&g), Some(ElfError::NotExecutable), "byte {i}");
        }
    }

    #[test]
    fn phdr_table_limits() {
        let mut f = exe();
        f[54] = 32; // e_phentsize
        assert_eq!(err(&f), Some(ElfError::NotExecutable));
        let mut f = exe();
        f[56..58].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(err(&f), Some(ElfError::NotExecutable));
        let mut f = exe();
        f[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
        assert_eq!(err(&f), Some(ElfError::NotExecutable));
        let mut f = exe();
        f[32..40].copy_from_slice(&0x1fe0u64.to_le_bytes()); // past EOF
        assert_eq!(err(&f), Some(ElfError::NotExecutable));
        let mut f = exe();
        f[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(err(&f), Some(ElfError::NotExecutable));
    }

    #[test]
    fn bad_segments_are_einval() {
        let cases: [[u64; 5]; 4] = [
            [0, 0x400000, 0x3000, 0x2000, 0x1000],        // filesz > memsz
            [0, u64::MAX - 0x10, 0x1000, 0x2000, 0x1000], // vaddr + memsz overflows
            [0x10, 0x400000, 0x1000, 0x1000, 0x1000],     // offset not congruent
            [u64::MAX - 4, 0x400000, 0x1000, 0x1000, 0x1000], // offset + filesz overflows
        ];
        for v in cases {
            let mut f = exe();
            set_phdr(&mut f, 0, PT_LOAD, v);
            assert_eq!(err(&f), Some(ElfError::BadSegment), "{v:x?}");
        }
    }

    #[test]
    fn zero_size_load_and_odd_alignment() {
        let mut f = exe();
        set_phdr(&mut f, 0, PT_LOAD, [0, 0x400000, 0, 0, 3]);
        assert_eq!(err(&f), Some(ElfError::NotExecutable)); // nothing to load
        let mut f = exe();
        set_phdr(&mut f, 0, PT_LOAD, [0, 0x400000, 0x2000, 0x2000, 3]);
        assert_eq!(ElfExecutable::parse(&f[..]).unwrap().align, PAGE_SIZE);
    }

    #[test]
    fn interpreter_path() {
        let mut f = exe();
        f[56..58].copy_from_slice(&2u16.to_le_bytes());
        f[0x1000..0x100c].copy_from_slice(b"/lib/ld.so\0\0");
        set_phdr(&mut f, 1, PT_INTERP, [0x1000, 0, 11, 11, 1]);
        assert_eq!(
            ElfExecutable::parse(&f[..]).unwrap().interp.unwrap(),
            b"/lib/ld.so"
        );
        set_phdr(&mut f, 1, PT_INTERP, [0x1000, 0, 10, 10, 1]); // unterminated
        assert_eq!(err(&f), Some(ElfError::NotExecutable));
        set_phdr(&mut f, 1, PT_INTERP, [0x1000, 0, 1, 1, 1]); // too short
        assert_eq!(err(&f), Some(ElfError::NotExecutable));
        set_phdr(&mut f, 1, PT_INTERP, [0x1ff0, 0, 0x100, 0x100, 1]); // past EOF
        assert_eq!(err(&f), Some(ElfError::Truncated));
    }

    fn seg(vaddr: u64, offset: u64, file: usize, mem: usize) -> ElfSegment {
        ElfSegment {
            vaddr,
            mem_size: mem,
            file_size: file,
            flags: SegmentFlags::from_elf_flags(4),
            offset,
        }
    }

    #[test]
    fn file_pages_are_whole_pages_of_the_file_part() {
        // Text at 0x401000, file 0x1000..0x3800: two whole pages
        let t = seg(0x401000, 0x1000, 0x2800, 0x2800);
        assert_eq!(t.file_pages(0, 0), Some((0x401000, 0x403000, 0x1000)));
        // Unaligned start: the first page from its page of the file
        let d = seg(0x403e10, 0x2e10, 0x1300, 0x5000);
        assert_eq!(d.file_pages(0, 0), Some((0x403000, 0x405000, 0x2000)));
        // Its first page already the previous segment's
        assert_eq!(
            d.file_pages(0, 0x404000),
            Some((0x404000, 0x405000, 0x3000))
        );
        // Under a page of file data, or offset not congruent: none
        assert_eq!(seg(0x405000, 0x4000, 0x800, 0x2000).file_pages(0, 0), None);
        assert_eq!(seg(0x405000, 0x4010, 0x4000, 0x4000).file_pages(0, 0), None);
        // Overflow: none, no panic
        assert_eq!(t.file_pages(u64::MAX, 0), None);
    }

    #[test]
    fn page_fill_stays_in_bounds() {
        // Unaligned start: first page from its offset, rest of the page
        let s = seg(0x401ff0, 0x1ff0, 0x30, 0x2000);
        assert_eq!(
            s.page_fill(0, 0x401000, 0x10000),
            Some((0xff0, 0x1ff0, 0x10))
        );
        assert_eq!(s.page_fill(0, 0x402000, 0x10000), Some((0, 0x2000, 0x20)));
        // Past the file part: bss only
        assert_eq!(s.page_fill(0, 0x403000, 0x10000), None);
        // Before the segment
        assert_eq!(s.page_fill(0, 0x400000, 0x10000), None);
        // File shorter than p_filesz: clamped to what was read
        assert_eq!(s.page_fill(0, 0x401000, 0x1ff8), Some((0xff0, 0x1ff0, 8)));
        assert_eq!(s.page_fill(0, 0x402000, 0x1ff8), None);
        // Never more than a page, whatever the sizes
        let big = seg(0x400000, 0, usize::MAX, usize::MAX);
        let (d, _, n) = big.page_fill(0, 0x400000, usize::MAX).unwrap();
        assert!(d + n <= PAGE_SIZE as usize);
        // Overflowing base or offset: nothing, no panic
        assert_eq!(s.page_fill(u64::MAX, 0x401000, 0x10000), None);
        let o = seg(0x400000, u64::MAX - 2, 0x10, 0x10);
        let (_, src, n) = o.page_fill(0, 0x400000, usize::MAX).unwrap();
        assert!(src.checked_add(n).is_some());
        assert_eq!(o.page_fill(0, 0x401000, usize::MAX), None);
        assert_eq!(s.page_fill(0, u64::MAX & !0xfff, 0x10000), None);
    }

    #[test]
    fn relocations_stream_from_the_file() {
        let mut f = exe();
        f[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        f[56..58].copy_from_slice(&2u16.to_le_bytes());
        let d = 0x1000;
        for (i, (tag, v)) in [(DT_RELA, 0x401800u64), (DT_RELASZ, 3 * 24), (0, 0)]
            .into_iter()
            .enumerate()
        {
            f[d + i * 16..d + i * 16 + 8].copy_from_slice(&tag.to_le_bytes());
            f[d + i * 16 + 8..d + i * 16 + 16].copy_from_slice(&v.to_le_bytes());
        }
        set_phdr(&mut f, 1, PT_DYNAMIC, [d as u64, 0, 0x30, 0x30, 8]);
        // Two RELATIVE entries around another type
        for (i, kind) in [R_RELATIVE, 1, R_RELATIVE].into_iter().enumerate() {
            let r = 0x1800 + i * 24;
            f[r..r + 8].copy_from_slice(&(0x10 * i as u64).to_le_bytes());
            f[r + 8..r + 16].copy_from_slice(&(kind as u64).to_le_bytes());
            f[r + 16..r + 24].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        }
        let e = ElfExecutable::parse(&f[..]).unwrap();
        let r = relocs(&e, &f);
        assert_eq!(r.len(), 2);
        assert_eq!((r[1].offset, r[1].addend), (0x20, 3));
        // Cut short by the end of the file: the entries read so far
        let e = ElfExecutable::parse(&f[..0x1818]).unwrap();
        assert!(relocs(&e, &f[..0x1818]).len() <= 2);
    }

    #[test]
    fn malformed_dynamic_never_panics() {
        let mut f = exe();
        f[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        f[56..58].copy_from_slice(&2u16.to_le_bytes());
        for (off, sz) in [(0x1ff8u64, 0x100u64), (u64::MAX, 8), (0x1000, 0x10)] {
            set_phdr(&mut f, 1, PT_DYNAMIC, [off, 0, sz, sz, 8]);
            let e = ElfExecutable::parse(&f[..]).unwrap();
            assert!(relocs(&e, &f).is_empty());
        }
        // DT_RELA pointing anywhere, huge DT_RELASZ
        let d = 0x1000;
        f[d..d + 8].copy_from_slice(&DT_RELA.to_le_bytes());
        f[d + 8..d + 16].copy_from_slice(&0x401f00u64.to_le_bytes());
        f[d + 16..d + 24].copy_from_slice(&DT_RELASZ.to_le_bytes());
        f[d + 24..d + 32].copy_from_slice(&u64::MAX.to_le_bytes());
        set_phdr(&mut f, 1, PT_DYNAMIC, [d as u64, 0, 0x30, 0x30, 8]);
        let e = ElfExecutable::parse(&f[..]).unwrap();
        assert!(relocs(&e, &f).is_empty());
    }

    fn elf_with_segs(segs: &[(u64, usize)]) -> ElfExecutable {
        ElfExecutable {
            entry: 0,
            segments: segs
                .iter()
                .map(|&(vaddr, mem_size)| ElfSegment {
                    vaddr,
                    mem_size,
                    file_size: 0,
                    flags: SegmentFlags::from_elf_flags(4),
                    offset: 0,
                })
                .collect(),
            is_pie: false,
            rela: None,
            phdr: 0,
            phent: 56,
            phnum: segs.len() as u64,
            align: PAGE_SIZE,
            interp: None,
        }
    }

    fn spans(segs: &[(u64, usize)]) -> Vec<(u64, u64, usize)> {
        image_spans(&elf_with_segs(segs), 0)
            .iter()
            .map(|s| (s.start, s.end, s.seg))
            .collect()
    }

    #[test]
    fn spans_sorted_whatever_the_file_order() {
        let p = PAGE_SIZE;
        let s = spans(&[(6 * p, 2 * p as usize), (4 * p, p as usize)]);
        assert_eq!(s, [(4 * p, 5 * p, 1), (6 * p, 8 * p, 0)]);
    }

    #[test]
    fn spans_later_segment_owns_shared_page() {
        let p = PAGE_SIZE;
        // Text ends mid-page, data starts in that page
        let s = spans(&[(4 * p, p as usize + 0x10), (5 * p + 0x10, p as usize)]);
        assert_eq!(s, [(4 * p, 5 * p, 0), (5 * p, 7 * p, 1)]);
    }

    #[test]
    fn spans_overlap_goes_to_the_later() {
        let p = PAGE_SIZE;
        // A later segment inside an earlier one splits it
        let s = spans(&[(4 * p, 4 * p as usize), (5 * p, p as usize), (0, 0)]);
        assert_eq!(s, [(4 * p, 5 * p, 0), (5 * p, 6 * p, 1), (6 * p, 8 * p, 0)]);
        // An earlier one inside a later one vanishes
        let s = spans(&[(5 * p, p as usize), (4 * p, 4 * p as usize)]);
        assert_eq!(s, [(4 * p, 8 * p, 1)]);
    }
}
