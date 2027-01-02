//! execve implementation
//!
//! Replaces the current process image with a new program.

use crate::arch::ArchPageTable;
use crate::fs::FileRef;
use crate::fs::file::DenyWrite;
use crate::fs::file::flags::{AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW};
use crate::util::string::strscpy_pad;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::arch::phys_to_virt;
use crate::mm::pgtable::PgTables;
use crate::mm::{Mm, Prot, offset_in_page, page_align_down};

use super::binfmt_elf::{
    ElfExecutable, apply_relocations, check_segments, image_layout, image_vmas, interp_base,
    load_elf_segments, segment_vmas,
};
use super::cap::{ExecCreds, exec_creds};
use super::current::{self, current};
use super::sched;
use super::tasklist::{TASKLIST, TaskRef, task_ref};
use crate::arch::{CurrentArch, UserModeOps};
use crate::fs::{File, LookupFlags, MAY_EXEC, Path, dac, flags as fflags, mount, namei};
use crate::mm::PAGE_SIZE;
use crate::mm::{ELF_ET_DYN_BASE, MmLayout, STACK_TOP};
use crate::task::Task;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use core::convert::Infallible;
use core::sync::atomic::Ordering;

pub use super::argstr::ArgStrings;

/// Room for argument and environment strings whatever RLIMIT_STACK
/// (Linux ARG_MAX: 32 pages)
const ARG_MAX: usize = 32 * PAGE_SIZE as usize;

/// Longest argument or environment string, NUL included (Linux
/// MAX_ARG_STRLEN: 32 pages)
const MAX_ARG_STRLEN: usize = 32 * PAGE_SIZE as usize;

/// Most argument or environment strings (Linux MAX_ARG_STRINGS)
const MAX_ARG_STRINGS: usize = 0x7FFF_FFFF;

/// The stack limit the strings may take at most 3/4 of (Linux _STK_LIM)
const STK_LIM: u64 = 8 << 20;

/// Stack room above the arguments in the initial stack VMA (Linux
/// setup_arg_pages: stack_expand)
const STACK_EXPAND_PAGES: usize = 32;

/// The user pointer `i` of a NULL-terminated array (Linux
/// get_user_arg_ptr): EFAULT
fn arg_ptr(argv: UserPtr<u64>, i: usize) -> KernelResult<u64> {
    let p = argv.offset(i).ok_or(KernelError::BadAddress)?;
    Ok(p.read()?)
}

/// The strings in a NULL-terminated user array (Linux count): EFAULT,
/// E2BIG past MAX_ARG_STRINGS; a fatal signal ends the walk
fn count(argv: UserPtr<u64>) -> KernelResult<usize> {
    if argv.is_null() {
        return Ok(0);
    }
    let mut i = 0;
    while arg_ptr(argv, i)? != 0 {
        if i >= MAX_ARG_STRINGS {
            return Err(KernelError::ArgListTooLong);
        }
        i += 1;
        if crate::signal::fatal_signal_pending() {
            return Err(KernelError::RestartNoHand);
        }
        sched::cond_resched();
    }
    Ok(i)
}

/// Bytes the strings may take on the new stack (Linux
/// bprm_stack_limits): a quarter of RLIMIT_STACK, at most 3/4 of
/// _STK_LIM and at least ARG_MAX, less the argv and envp pointers
/// (argc counted as at least 1); E2BIG if they leave nothing
fn arg_limit(argc: usize, envc: usize) -> KernelResult<usize> {
    use crate::task::rlimit::{RLIMIT_STACK, rlimit};
    let quarter = usize::try_from(rlimit(RLIMIT_STACK) / 4).unwrap_or(usize::MAX);
    let limit = ((STK_LIM / 4 * 3) as usize).min(quarter).max(ARG_MAX);
    let ptrs = argc
        .max(1)
        .checked_add(envc)
        .and_then(|n| n.checked_mul(8))
        .ok_or(KernelError::ArgListTooLong)?;
    limit
        .checked_sub(ptrs)
        .filter(|&l| l > 0)
        .ok_or(KernelError::ArgListTooLong)
}

/// Copy the `n` strings of user array `argv`, packed, each charged
/// with its NUL against `budget` (Linux copy_strings): one longer than
/// MAX_ARG_STRLEN, or past the budget, is E2BIG; EFAULT; ENOMEM
fn copy_strings(argv: UserPtr<u64>, n: usize, budget: &mut usize) -> KernelResult<ArgStrings> {
    let mut out = ArgStrings::new();
    for i in 0..n {
        let p = arg_ptr(argv, i)?;
        if p == 0 {
            return Err(KernelError::BadAddress);
        }
        out.push_user(p, MAX_ARG_STRLEN, budget)?;
        if crate::signal::fatal_signal_pending() {
            return Err(KernelError::RestartNoHand);
        }
    }
    Ok(out)
}

/// The argument and environment strings of an exec of `filename`
/// (Linux do_execveat_common): both arrays counted, the room for them
/// worked out from RLIMIT_STACK, then the file name, the environment
/// and the arguments (at least an empty argv[0]) copied against it
fn copy_args(
    filename: &[u8],
    argv: UserPtr<u64>,
    envp: UserPtr<u64>,
) -> KernelResult<(ArgStrings, ArgStrings)> {
    let argc = count(argv)?;
    let envc = count(envp)?;
    let mut budget = arg_limit(argc, envc)?;
    budget = budget
        .checked_sub(filename.len() + 1)
        .ok_or(KernelError::ArgListTooLong)?;
    let envp = copy_strings(envp, envc, &mut budget)?;
    let mut argv = copy_strings(argv, argc, &mut budget)?;
    // No arguments: argv[0] is "", so a program reading from argv[1]
    // does not walk into envp (Linux copy_string_kernel(""), charged)
    if argc == 0 {
        budget.checked_sub(1).ok_or(KernelError::ArgListTooLong)?;
        argv.push(b"")?;
    }
    Ok((argv, envp))
}

/// What the new image tells the program through the auxiliary vector
struct ExecInfo<'a> {
    /// Entry point (AT_ENTRY)
    entry: u64,
    /// Program headers in memory (AT_PHDR, AT_PHENT, AT_PHNUM)
    phdr: u64,
    phent: u64,
    phnum: u64,
    /// Path the program was executed as (AT_EXECFN)
    execfn: &'a [u8],
    /// Where the program interpreter was loaded (AT_BASE; 0 without one)
    base: u64,
    /// The new image's credentials (AT_UID/AT_EUID/AT_GID/AT_EGID):
    /// the caller's, or the staged set-id creds (`exec_creds`)
    cred: &'a crate::task::Cred,
    /// A secure exec (set-id: Linux `bprm->secureexec`, AT_SECURE)
    secure: bool,
}

/// Writes the initial stack image through the new page table
struct StackWriter<'a> {
    tables: PgTables<'a>,
    /// Next free byte below the data written so far
    top: u64,
}

impl StackWriter<'_> {
    /// Copy `data` to user address `va`, a page at a time
    fn write(&self, va: u64, data: &[u8]) -> KernelResult<()> {
        let mut done = 0;
        while done < data.len() {
            let at = va + done as u64;
            let n = (PAGE_SIZE as usize - offset_in_page(at)).min(data.len() - done);
            let phys = self.tables.translate(at).ok_or(KernelError::BadAddress)?;
            // SAFETY: `phys` is a stack frame of the new address space,
            // mapped above, and `n` bytes stay within its page
            unsafe {
                core::ptr::copy_nonoverlapping(data[done..].as_ptr(), phys_to_virt(phys), n);
            }
            done += n;
        }
        Ok(())
    }

    /// Push bytes below the current top; their address
    fn push(&mut self, data: &[u8]) -> KernelResult<u64> {
        self.top -= data.len() as u64;
        self.write(self.top, data)?;
        Ok(self.top)
    }

    /// Push a NUL-terminated string; its address
    fn push_str(&mut self, s: &[u8]) -> KernelResult<u64> {
        self.push(&[0])?;
        self.push(s)
    }
}

/// Stores consecutive words to the new stack through a small 128 B buffer
struct WordWriter<'a, 'b> {
    w: &'a StackWriter<'b>,
    /// Where the buffered words go
    at: u64,
    buf: [u8; 128],
    n: usize,
}

impl<'a, 'b> WordWriter<'a, 'b> {
    fn new(w: &'a StackWriter<'b>, at: u64) -> Self {
        Self {
            w,
            at,
            buf: [0; 128],
            n: 0,
        }
    }

    fn put(&mut self, v: u64) -> KernelResult<()> {
        if self.n == self.buf.len() {
            self.flush()?;
        }
        self.buf[self.n..self.n + 8].copy_from_slice(&v.to_le_bytes());
        self.n += 8;
        Ok(())
    }

    fn flush(&mut self) -> KernelResult<()> {
        self.w.write(self.at, &self.buf[..self.n])?;
        self.at += self.n as u64;
        self.n = 0;
        Ok(())
    }
}

/// Auxiliary vector (Linux fs/binfmt_elf.c create_elf_tables)
/// Entries of the auxiliary vector, AT_NULL included
const AUXV_LEN: usize = 20;

fn write_auxv(
    out: &mut WordWriter<'_, '_>,
    info: &ExecInfo<'_>,
    random: u64,
    execfn: u64,
    platform: u64,
) -> KernelResult<()> {
    const AT_NULL: u64 = 0;
    const AT_PHDR: u64 = 3;
    const AT_PHENT: u64 = 4;
    const AT_PHNUM: u64 = 5;
    const AT_PAGESZ: u64 = 6;
    const AT_BASE: u64 = 7;
    const AT_FLAGS: u64 = 8;
    const AT_ENTRY: u64 = 9;
    const AT_UID: u64 = 11;
    const AT_EUID: u64 = 12;
    const AT_GID: u64 = 13;
    const AT_EGID: u64 = 14;
    const AT_PLATFORM: u64 = 15;
    const AT_HWCAP: u64 = 16;
    const AT_CLKTCK: u64 = 17;
    const AT_SECURE: u64 = 23;
    const AT_RANDOM: u64 = 25;
    const AT_HWCAP2: u64 = 26;
    const AT_EXECFN: u64 = 31;
    const AT_MINSIGSTKSZ: u64 = 51;
    let c = info.cred;
    let mut emit = |k: u64, v: u64| -> KernelResult<()> {
        out.put(k)?;
        out.put(v)
    };
    emit(AT_HWCAP, crate::arch::elf_hwcap())?;
    emit(AT_PAGESZ, PAGE_SIZE)?;
    emit(AT_CLKTCK, 100)?;
    emit(AT_PHDR, info.phdr)?;
    emit(AT_PHENT, info.phent)?;
    emit(AT_PHNUM, info.phnum)?;
    emit(AT_BASE, info.base)?;
    emit(AT_FLAGS, 0)?;
    emit(AT_ENTRY, info.entry)?;
    emit(AT_UID, u64::from(c.uid.raw()))?;
    emit(AT_EUID, u64::from(c.euid.raw()))?;
    emit(AT_GID, u64::from(c.gid.raw()))?;
    emit(AT_EGID, u64::from(c.egid.raw()))?;
    emit(AT_SECURE, u64::from(info.secure))?;
    emit(AT_RANDOM, random)?;
    emit(AT_HWCAP2, crate::arch::elf_hwcap2())?;
    emit(AT_EXECFN, execfn)?;
    emit(AT_MINSIGSTKSZ, crate::arch::min_sigstksz())?;
    emit(AT_PLATFORM, platform)?;
    emit(AT_NULL, 0)
}

/// Map the user stack below STACK_TOP and build the initial process
/// stack (Linux layout): strings and AT_RANDOM bytes at the top, then
/// the auxiliary vector, envp, argv and argc at the 16-byte aligned
/// initial stack pointer.
///
/// Returns where argv, envp and the SP went.
/// The initial stack's pages: those the stack image takes (mapped at
/// exec), and those of its VMA, from RLIMIT_STACK and with room to run
/// above the image (Linux setup_arg_pages: stack_expand)
struct StackSize {
    mapped: usize,
    pages: usize,
    /// Words below the strings: argc, the argv and envp pointers with
    /// their NULLs, the auxiliary vector
    words: usize,
}

impl StackSize {
    fn new(argv: &ArgStrings, envp: &ArgStrings, execfn: &[u8], secure: bool) -> Self {
        // RLIMIT_STACK in whole pages (Linux rlim_cur & PAGE_MASK); a
        // secure exec clamps it to _STK_LIM (Linux begin_new_exec)
        let mut rlim_bytes = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_STACK);
        if secure && rlim_bytes > STK_LIM {
            rlim_bytes = STK_LIM;
        }
        let rlim = usize::try_from(rlim_bytes / PAGE_SIZE).unwrap_or(usize::MAX);
        // What the image holds: its strings were bounded by copy_args
        // (Linux bprm_stack_limits), plus a script's interpreter
        let strings = argv.bytes().len() + envp.bytes().len();
        let words = 1 + argv.len() + 1 + envp.len() + 1 + 2 * AUXV_LEN;
        let need = strings + execfn.len() + 64 + 16 + words * 8 + 64;
        let mapped = need.div_ceil(PAGE_SIZE as usize) + 1;
        // The VMA is the image and stack_expand's room above it, never
        // past RLIMIT_STACK, nor below the image (Linux setup_arg_pages:
        // stack_expand = min(rlim_stack, stack_size + stack_expand), an
        // expand_stack that only grows); faults grow it down from there
        // up to RLIMIT_STACK (mm::expand_downwards)
        Self {
            mapped,
            pages: (mapped + STACK_EXPAND_PAGES).min(rlim).max(mapped),
            words,
        }
    }

    /// The bottom of the stack VMA
    fn bottom(&self) -> u64 {
        STACK_TOP - self.pages as u64 * PAGE_SIZE
    }
}

/// Map the new image's page `frame` at `va`: the address space frees it
/// from then on. It is freed automatically on drop if a page table cannot be allocated.
pub(super) fn map_frame(
    mm: &Mm,
    tables: PgTables<'_>,
    va: u64,
    frame: crate::mm::alloc::folio::OwnedFrame,
    prot: Prot,
) -> KernelResult<()> {
    let phys = frame.phys_u64();
    if tables.map_user_page(mm, va, phys, prot).is_err() {
        return Err(KernelError::OutOfMemory);
    }
    let _ = frame.into_raw_u64();
    crate::mm::vma::rmap::page_add_file_rmap(phys);
    Ok(())
}

fn setup_user_stack(
    mm: &Mm,
    tables: PgTables<'_>,
    argv: &ArgStrings,
    envp: &ArgStrings,
    info: &ExecInfo<'_>,
    size: &StackSize,
) -> KernelResult<MmLayout> {
    // Map only what the image uses (Linux setup_arg_pages: the rest of
    // the stack VMA faults in on first touch)
    let mapped = size.mapped;
    let map_bottom = STACK_TOP - (mapped as u64 * PAGE_SIZE);
    for i in 0..mapped {
        let va = map_bottom + (i as u64 * PAGE_SIZE);
        let mut frame = user_frame()?;
        frame.clear();
        map_frame(mm, tables, va, frame, Prot::READ | Prot::WRITE)?;
    }

    let mut w = StackWriter {
        tables,
        top: STACK_TOP - 8, // NULL end marker (Linux)
    };
    let execfn = w.push_str(info.execfn)?;
    // argv then envp strings, back to back (Linux arg_start..env_end)
    let env_end = w.top;
    let env_start = w.push(envp.bytes())?;
    let arg_start = w.push(argv.bytes())?;
    let platform = w.push_str(crate::arch::ELF_PLATFORM)?;
    let mut rnd = [0u8; 16];
    let _ = crate::random::get_random_bytes(&mut rnd, 0);
    w.top &= !15;
    let random = w.push(&rnd)?;

    // argc, argv[], NULL, envp[], NULL, auxv pairs, streamed to the
    // stack: each string's address found by walking the NULs
    let sp = (w.top - size.words as u64 * 8) & !15;
    let mut out = WordWriter::new(&w, sp);
    out.put(argv.len() as u64)?;
    for (strs, start) in [(argv, arg_start), (envp, env_start)] {
        let mut at = start;
        for s in strs.iter() {
            out.put(at)?;
            at += s.len() as u64 + 1;
        }
        out.put(0)?;
    }
    write_auxv(&mut out, info, random, execfn, platform)?;
    out.flush()?;

    // The kernel wrote through the linear map (arm64: clean the data
    // cache for the user mapping)
    let mut va = page_align_down(sp);
    while va < STACK_TOP {
        if let Some(phys) = tables.translate(va) {
            crate::arch::paging::sync_page(page_align_down(phys), false);
        }
        va += PAGE_SIZE;
    }

    let area = MmLayout {
        arg_start,
        arg_end: env_start,
        env_start,
        env_end,
        start_stack: sp,
        ..MmLayout::default()
    };
    Ok(area)
}

/// The highest free page below mmap_base clear of `vmas` (Linux
/// get_unmapped_area, top-down)
fn free_page(vmas: &[crate::mm::Vma]) -> Option<u64> {
    let mut spans: Vec<(u64, u64)> = vmas.iter().map(crate::mm::Vma::range).collect();
    highest_gap(&mut spans, crate::mm::mmap_base(), crate::mm::MMAP_MIN_ADDR)
}

/// The highest page in `[low, top)` that no span `[start, end)` of
/// `spans` overlaps (page-aligned bounds; spans may overlap or nest):
/// walked by start with the highest end so far, each gap below the
/// next start is free (Linux unmapped_area_topdown's gap search)
fn highest_gap(spans: &mut [(u64, u64)], top: u64, low: u64) -> Option<u64> {
    spans.sort_unstable();
    let mut reach = low;
    let mut best = None;
    let ends = spans.iter().copied().chain(core::iter::once((top, top)));
    for (start, end) in ends {
        let hi = start.min(top);
        if hi > reach && hi - reach >= PAGE_SIZE {
            best = Some(hi - PAGE_SIZE);
        }
        reach = reach.max(end);
        if reach >= top {
            break;
        }
    }
    best
}

/// The arch's signal return page, if it has one (arm64: Linux's vDSO
/// sigtramp), mapped read+exec in free space clear of the new image's
/// `vmas`; its VMA
fn map_sigpage(
    mm: &Mm,
    tables: PgTables<'_>,
    vmas: &[crate::mm::Vma],
) -> KernelResult<Option<crate::mm::Vma>> {
    use crate::mm::VmFlags;
    let Some(code) = crate::arch::signal::SIGPAGE else {
        return Ok(None);
    };
    let va = free_page(vmas).ok_or(KernelError::OutOfMemory)?;
    let mut frame = user_frame()?;
    frame.clear();
    let page = frame.as_bytes_mut();
    for (i, w) in code.iter().enumerate() {
        page[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    crate::arch::paging::sync_page(frame.phys_u64(), true);
    map_frame(mm, tables, va, frame, Prot::READ | Prot::EXEC)?;
    let vma = anon_vma(va, va + PAGE_SIZE, Prot::READ | Prot::EXEC).with_flags(VmFlags::SIGPAGE);
    Ok(Some(vma))
}

pub(super) fn anon_vma(start: u64, end: u64, prot: crate::mm::Prot) -> crate::mm::Vma {
    use crate::mm::{VmFlags, Vma, vma::anon_vma::AnonVma};
    // Past exec's point of no return: failure cannot be reported
    Vma::new_anon(start, end, prot, VmFlags::ANONYMOUS, AnonVma::new_nofail())
}

/// The executable being loaded, read in place (Linux bprm->file and
/// elf_read): never copied whole into memory
/// Follow `#!` lines from the opened file to the program that runs
/// (Linux exec_binprm with binfmt_script): each script level puts its
/// interpreter (and argument) in front of argv and opens it; more than
/// MAX_DEPTH levels is ELOOP. A script named through a close-on-exec fd
/// (execveat) cannot be reopened by its interpreter: ENOENT.
fn resolve_scripts(
    mut file: FileRef,
    mut argv: ArgStrings,
    path: &[u8],
    path_inaccessible: bool,
) -> KernelResult<(FileRef, ArgStrings)> {
    use crate::task::binfmt_script::{BINPRM_BUF_SIZE, MAX_DEPTH, parse, rewrite_argv};
    let mut name = path.to_vec();
    for depth in 0.. {
        let head = {
            let image = FileImage::new(&file)?;
            let n = (image.size as usize).min(BINPRM_BUF_SIZE);
            crate::task::binfmt_elf::ElfSource::read_at(&image, 0, n).ok_or(KernelError::Io)?
        };
        let (interp, arg) = match parse(&head) {
            None => break,
            Some(r) => r?,
        };
        if depth >= MAX_DEPTH {
            return Err(KernelError::TooManySymlinks);
        }
        if path_inaccessible {
            return Err(KernelError::NotFound);
        }
        argv = rewrite_argv(&argv, interp, arg, &name)?;
        name = interp.to_vec();
        file = kernel_open_exec(interp)?;
    }
    Ok((file, argv))
}

pub(super) struct FileImage<'a> {
    file: &'a File,
    /// Size when exec opened it (segments past it read as zeros)
    pub(super) size: u64,
}

impl FileImage<'_> {
    fn new(file: &File) -> KernelResult<FileImage<'_>> {
        let size = file.get_inode().ok_or(KernelError::NotFound)?.get_size();
        if size == 0 {
            return Err(KernelError::ExecFormat); // Empty file can't be executable
        }
        Ok(FileImage { file, size })
    }

    /// Fill `buf` from offset `off`; the bytes read (fewer at the end
    /// of the file)
    pub(super) fn read_into(&self, buf: &mut [u8], off: u64) -> KernelResult<usize> {
        let mut done = 0;
        while done < buf.len() {
            let n = self
                .file
                .pread(&mut buf[done..], off + done as u64)
                .map_err(|_| KernelError::Io)?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }
}

impl crate::task::binfmt_elf::ElfSource for FileImage<'_> {
    fn read_at(&self, off: u64, len: usize) -> Option<Vec<u8>> {
        let mut v = alloc::vec![0u8; len];
        (self.read_into(&mut v, off).ok()? == len).then_some(v)
    }
}

/// A frame for the new image's user memory (its segments, stack and
/// sigpage): stops at the kernel's reserve and is charged to the
/// caller's memory cgroup like any user page
/// (`mm::vma::fault::alloc_user_charged`; Linux brings these pages in
/// by faults on the new mm, whose owner is the caller), ENOMEM if
/// either fails
pub(super) fn user_frame() -> KernelResult<crate::mm::alloc::folio::OwnedFrame> {
    crate::mm::vma::fault::alloc_user_charged(crate::mm::memcontrol::ChargeKind::Anon)
        .ok_or(KernelError::OutOfMemory)
}

/// Check if `current->fs` is shared with any task outside the caller's
/// thread group (Linux `check_unsafe_exec` `LSM_UNSAFE_SHARE`). If not,
/// sets `FsStruct.in_exec` via an RAII guard until `de_thread` completes
/// so no racing `clone(CLONE_FS)` can attach.
fn check_unsafe_fs() -> (bool, Option<crate::fs::fsstruct::InExecGuard>) {
    let me = current();
    let Some(fs) = me.fs() else {
        return (false, None);
    };
    let table = TASKLIST.read();
    let mut n_fs = 0usize;
    for t in table.threads(me.pid) {
        if t.task.task_lock().fs().is_some_and(|f| Arc::ptr_eq(f, &fs)) {
            n_fs += 1;
        }
    }
    // `FsStruct.seq` is a leaf under `TASKLIST` (doc/LOCKING.md); no
    // `Task.alloc_lock` is held here
    match fs.begin_exec(n_fs.max(1)) {
        Some(g) => (false, Some(g)),
        None => (true, None),
    }
}

/// Name, dumpability, credentials and personality flags a new image
/// gets (Linux `begin_new_exec` sets them after `exec_mmap`, under
/// `cred_guard_mutex` and `exec_update_lock`)
struct ExecIdentity {
    name: [u8; 16],
    dumpable: u8,
    /// A secure exec (Linux `bprm->secureexec`)
    secure: bool,
    /// Effective/fs ids or permitted caps changed (`commit_creds`)
    creds_raised: bool,
    /// Personality bits cleared on set-id/cap-gaining exec
    per_clear: u32,
    /// Staged credentials published unconditionally under `exec_update_lock`
    /// (matching Linux `commit_creds(bprm->cred)`).
    cred: Arc<crate::task::Cred>,
}

/// The new image's identity, decided before the point of no return and
/// applied by `exec_replace_image` with the new mm: comm is the file
/// name's last component (at most 15 bytes); the task is non-dumpable
/// (suid_dumpable 0) when unreadable (`would_dump`), when old effective
/// ids differ from real ids (`begin_new_exec`), or when effective/fs
/// ids or permitted caps changed (`commit_creds`). A ptracer-downgraded
/// set-id exec whose ids stay equal to the caller's remains dumpable,
/// matching Linux.
fn exec_identity(path: &[u8], file: &File, staged: ExecCreds) -> ExecIdentity {
    use super::dumpable::{SUID_DUMP_DISABLE, SUID_DUMP_USER};
    let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let mut name = [0u8; 16];
    strscpy_pad(&mut name, base);
    let readable = file
        .get_inode()
        .is_some_and(|i| crate::fs::dac::permission(&i, crate::fs::MAY_READ).is_ok());
    let old_ids_match =
        crate::task::with_current_cred(|old| old.euid == old.uid && old.egid == old.gid);
    let dumpable = if readable && old_ids_match && !staged.creds_raised {
        SUID_DUMP_USER
    } else {
        SUID_DUMP_DISABLE
    };
    ExecIdentity {
        name,
        dumpable,
        secure: staged.secure,
        creds_raised: staged.creds_raised,
        per_clear: staged.per_clear,
        cred: staged.cred,
    }
}

/// End the other threads of the caller's group and wait until they
/// have exited and, but for the leader, been released (Linux
/// de_thread: a traced zombie waits for its tracer); a non-leader
/// caller then takes the leader's place. EAGAIN if the group is exiting, or a fatal signal
/// arrives meanwhile (the caller then dies on its way out). Threads
/// running user code end at their next syscall or fault (P7: IRQ
/// return).
fn de_thread(me: &crate::task::Task) -> KernelResult<()> {
    use crate::task::sched::{SleepState, schedule, set_current_state};

    let Some(sig) = me.signal() else {
        return Ok(());
    };
    if exec_waits(me) {
        if !crate::signal::start_exec_and_zap(me, sig) {
            return Err(KernelError::WouldBlock);
        }
        // Woken by each release of one of its threads and by its
        // leader's exit (Linux de_thread: TASK_KILLABLE until
        // notify_count drops, wake_up_process(sig->group_exec_task)
        // from __exit_signal and exit_notify: `exit::wake_exec`)
        let r = loop {
            set_current_state(SleepState::Killable);
            if !exec_waits(me) {
                break Ok(());
            }
            if crate::signal::fatal_signal_pending() {
                break Err(KernelError::WouldBlock);
            }
            schedule();
        };
        set_current_state(SleepState::Running);
        crate::signal::end_exec(me, sig);
        r?;
    }
    // Released after TASKLIST: the old leader and exited threads
    drop(take_leadership(me));
    Ok(())
}

/// Exec failed past its point of no return: the old image's other
/// threads may be gone, so the caller dies on its way out (Linux
/// bprm_execve: force_fatal_sig(SIGSEGV) unless a fatal signal is
/// already pending)
fn exec_fatal() {
    if !crate::signal::fatal_signal_pending() {
        crate::signal::force_sigsegv(&current());
    }
}

/// Execute a new program, replacing the current process image
///
/// This is the core of execve. It:
/// 1. Reads the executable file
/// 2. Parses the ELF
/// 3. Creates a new address space
/// 4. Loads the program
/// 5. Sets up the stack with argv/envp
/// 6. Updates the current task
///
/// On success, this function never returns - it jumps to the new program.
/// On error, it returns the error code and the process continues.
pub fn do_execve(
    path: Vec<u8>,
    argv: ArgStrings,
    envp: ArgStrings,
    syscall_nr: u64,
) -> KernelResult<Infallible> {
    let mut open = kernel_open_exec;
    exec_file(path, &mut open, false, argv, envp, syscall_nr)
}

/// do_execve with the file opened by `open` from the name (Linux
/// bprm->filename: the path, or /dev/fd/N[/path] for execveat), once
/// the credential guard is held
#[inline(never)]
fn exec_file(
    path: Vec<u8>,
    open: &mut dyn FnMut(&[u8]) -> KernelResult<FileRef>,
    path_inaccessible: bool,
    argv: ArgStrings,
    envp: ArgStrings,
    syscall_nr: u64,
) -> KernelResult<Infallible> {
    let guard = crate::signal::CredGuard::lock(&current())?;
    let (unsafe_share, in_exec) = check_unsafe_fs();
    super::ucount::nproc_exec_check()?;
    let pathname = &path[..];
    let file = open(pathname)?;
    let (file, argv) = resolve_scripts(file, argv, pathname, path_inaccessible)?;
    let exe_file = DenyWrite::new(&file)?;
    sched::sched_exec();

    let loaded = load_exec_image(&file, pathname, &argv, &envp, unsafe_share)?;

    // The new address space's VMAs, while a failure (ENOMEM) still
    // returns to the old image: nothing of it is touched
    install_exec_vmas(
        &loaded.mm,
        exe_file,
        loaded.start_brk,
        loaded.code,
        loaded.args,
        loaded.vmas,
    )?;

    // Point of no return (Linux begin_new_exec): failures below kill the
    // process instead of returning to the old image.
    let exec_event = begin_new_exec_state(in_exec, loaded.ident.secure)?;

    // Linux checks RLIMIT_AS via may_expand_vm in setup_arg_pages / elf_map
    // after begin_new_exec (point of no return): exceeding RLIMIT_AS is
    // fatal (SIGSEGV).
    if !loaded.mm.mmap_read().may_expand(0, 0) {
        exec_fatal();
        return Err(KernelError::OutOfMemory);
    }

    // exec_replace_image never returns: free everything owned here first.
    let LoadedExec {
        mm,
        entry_point,
        user_sp,
        ident,
        ..
    } = loaded;
    drop(file);
    drop(argv);
    drop(envp);
    drop(path);

    crate::task::ptrace::exec_event_arm(exec_event);
    exec_replace_image(mm, entry_point, user_sp, ident, guard, syscall_nr);
}

struct LoadedExec {
    mm: crate::mm::MmRef,
    entry_point: u64,
    user_sp: u64,
    start_brk: u64,
    code: MmLayout,
    args: MmLayout,
    vmas: Vec<crate::mm::Vma>,
    ident: ExecIdentity,
}

/// Parse the executable and optional PT_INTERP, load segments into a fresh
/// address space, apply static PIE relocations, and build the initial user
/// stack and VMA list (all before the point of no return).
fn load_exec_image(
    file: &FileRef,
    pathname: &[u8],
    argv: &ArgStrings,
    envp: &ArgStrings,
    unsafe_share: bool,
) -> KernelResult<LoadedExec> {
    let image = FileImage::new(file)?;
    let elf = ElfExecutable::parse(&image)?;
    let interp_file = match &elf.interp {
        Some(i) => Some(kernel_open_exec(i)?),
        None => None,
    };
    let _interp_deny = interp_file.as_ref().map(DenyWrite::new).transpose()?;
    let Ok(interp_image) = interp_file.as_deref().map(FileImage::new).transpose() else {
        return Err(KernelError::LibBad);
    };
    let Ok(interp) = interp_image.as_ref().map(ElfExecutable::parse).transpose() else {
        return Err(KernelError::LibBad);
    };

    let staged = exec_creds(file, unsafe_share)?;
    let base_addr = if elf.is_pie {
        ELF_ET_DYN_BASE & !(elf.align.max(PAGE_SIZE) - 1)
    } else {
        0
    };
    let maps = |f: &File| f.get_inode().is_some_and(|i| i.i_op().maps_cache());
    let exe_map = (maps(file) && !(elf.is_pie && interp.is_none())).then_some(file);
    let interp_map = interp_file.as_ref().filter(|f| maps(f));

    let stack = StackSize::new(argv, envp, pathname, staged.secure);
    check_segments(&elf, base_addr, stack.bottom(), exe_map.is_some())?;
    let interp_base = match &interp {
        Some(ie) => interp_base(ie, &elf, base_addr)?,
        None => 0,
    };
    if let Some(ie) = &interp {
        check_segments(ie, interp_base, stack.bottom(), interp_map.is_some())?;
    }
    let entry_point = match &interp {
        Some(ie) => ie.entry + interp_base,
        None => elf.entry + base_addr,
    };

    let Some(mut new_page_table) = ArchPageTable::new_user() else {
        return Err(KernelError::OutOfMemory);
    };
    new_page_table.copy_kernel_mappings();
    let mm = crate::mm::mm_alloc(new_page_table.root_table_phys())?;

    let (segments_end, args, vmas) = {
        let map = mm.mmap_read();
        let tables = PgTables::new(&mm, &map);
        let segments_end =
            load_elf_segments(&elf, &image, &mm, tables, base_addr, exe_map.is_some())?;
        if let (Some(ie), Some(iimg)) = (&interp, &interp_image) {
            load_elf_segments(ie, iimg, &mm, tables, interp_base, interp_map.is_some())?;
        }
        if elf.is_pie && interp.is_none() {
            apply_relocations(&elf, &image, base_addr, tables);
        }

        let info = ExecInfo {
            entry: elf.entry + base_addr,
            base: interp_base,
            phdr: if elf.phdr != 0 {
                elf.phdr + base_addr
            } else {
                0
            },
            phent: elf.phent,
            phnum: elf.phnum,
            execfn: pathname,
            cred: &staged.cred,
            secure: staged.secure,
        };
        let args = setup_user_stack(&mm, tables, argv, envp, &info, &stack)?;
        let mut vmas = image_vmas(&elf, base_addr, stack.bottom(), exe_map);
        if let Some(ie) = &interp {
            vmas.extend(segment_vmas(ie, interp_base, interp_map));
        }
        if let Some(v) = map_sigpage(&mm, tables, &vmas)? {
            vmas.push(v);
        }
        (segments_end, args, vmas)
    };
    let start_brk = segments_end
        .checked_next_multiple_of(PAGE_SIZE)
        .unwrap_or(crate::mm::TASK_SIZE);
    let code = image_layout(&elf, base_addr);
    let user_sp = args.start_stack;
    let ident = exec_identity(pathname, file, staged);

    Ok(LoadedExec {
        mm,
        entry_point,
        user_sp,
        start_brk,
        code,
        args,
        vmas,
        ident,
    })
}

/// Tear down the old image's threads, signals, keyrings, thread state, and
/// close-on-exec descriptors (Linux `begin_new_exec` / `setup_new_exec`).
fn begin_new_exec_state(
    in_exec: Option<crate::fs::fsstruct::InExecGuard>,
    secure: bool,
) -> KernelResult<u64> {
    let exec_event = crate::task::ptrace::exec_event_begin();
    if let Err(e) = de_thread(&current()) {
        exec_fatal();
        return Err(e);
    }
    drop(in_exec);
    crate::io::io_uring::task_cancel(true);
    if let Err(e) = crate::signal::exec_signals() {
        exec_fatal();
        return Err(e);
    }
    if secure
        && let Some(sig) = current().signal()
        && let Some(r) = sig.get_rlimit(crate::task::rlimit::RLIMIT_STACK)
        && r.rlim_cur > STK_LIM
    {
        sig.set_rlimit_cur(crate::task::rlimit::RLIMIT_STACK, STK_LIM);
    }
    crate::keys::keyring::exec_keyrings(&current());
    if let Ok(nr) = u32::try_from(current::current_pid())
        && let Some(p) = crate::task::pid::find_pid(crate::ns::init_pid_ns(), nr)
    {
        p.exec_done();
    }
    current().clear_flag(crate::task::pf::FORKNOEXEC);
    crate::arch::flush_thread();
    if let Err(e) = crate::task::fdtable::exec_task_fd() {
        exec_fatal();
        return Err(e);
    }
    Ok(exec_event)
}

/// Record the new executable's brk, exe file, code/arg layout, and VMAs
/// on `mm`, the address space being built; ENOMEM
fn install_exec_vmas(
    mm: &crate::mm::Mm,
    exe_file: DenyWrite,
    start_brk: u64,
    code: MmLayout,
    args: MmLayout,
    vmas: Vec<crate::mm::Vma>,
) -> KernelResult<()> {
    let mut m = mm.mmap_write();
    m.set_brk(start_brk);
    m.set_exe(exe_file);
    m.set_args(MmLayout {
        start_code: code.start_code,
        end_code: code.end_code,
        start_data: code.start_data,
        end_data: code.end_data,
        ..args
    });
    for vma in vmas {
        if vma.flags().contains(crate::mm::VmFlags::SIGPAGE) {
            mm.set_sigpage(vma.start());
        }
        let pages = vma.size() / crate::mm::PAGE_SIZE;
        m.insert_vma(vma)?;
        m.add_total_vm(pages);
    }
    Ok(())
}

/// sys_execve - execute the program at `pathname` with the
/// NULL-terminated argument and environment arrays `argv` and `envp`.
/// Does not return on success: the new program runs.
pub fn sys_execve(
    pathname: UserPtr<u8>,
    argv: UserPtr<u64>,
    envp: UserPtr<u64>,
) -> KernelResult<i64> {
    let path = crate::fs::namei::getname(pathname, false)?;
    let (argv, envp) = copy_args(&path, argv, envp)?;
    let nr = current::current_pt_regs().syscall_nr();
    match do_execve(path, argv, envp, nr)? {}
}

/// sys_execveat - execute a program relative to a directory file descriptor
/// (Linux do_execveat_common)
///
/// A relative `pathname` is resolved from `dirfd` (AT_FDCWD: the current
/// directory); an empty one with AT_EMPTY_PATH executes dirfd's own file
/// (fexecve); AT_SYMLINK_NOFOLLOW makes a final symlink ELOOP. Other
/// flags are EINVAL. The program's name (AT_EXECFN, comm) is the path,
/// or "/dev/fd/N" / "/dev/fd/N/path" when it came through dirfd. Does
/// not return on success: the new program runs.
pub fn sys_execveat(
    dirfd: i32,
    pathname: UserPtr<u8>,
    argv: UserPtr<u64>,
    envp: UserPtr<u64>,
    flags: i32,
) -> KernelResult<i64> {
    if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let path = crate::fs::namei::getname(pathname, flags & AT_EMPTY_PATH != 0)?;
    let name = exec_name(dirfd, &path);
    let (argv, envp) = copy_args(&name, argv, envp)?;
    // Linux BINPRM_FLAGS_PATH_INACCESSIBLE: the program came through a
    // close-on-exec fd, so a script's interpreter could not open it
    let via_fd = dirfd != AT_FDCWD && path.first() != Some(&b'/');
    let inaccessible = via_fd
        && crate::task::fdtable::current_fd_table()
            .lock()
            .get_fd_flags(super::Fd::from_raw(dirfd))
            & crate::fs::uapi::FD_CLOEXEC
            != 0;
    let mut open = |_: &[u8]| exec_lookup(dirfd, &path, flags).and_then(open_exec);
    let nr = current::current_pt_regs().syscall_nr();
    match exec_file(name, &mut open, inaccessible, argv, envp, nr)? {}
}

/// Open a file for execve (Linux `do_open_execat`): the walk's search
/// checks, then `may_open` for `MAY_EXEC` (`x` permission; `CAP_DAC_OVERRIDE`
/// only if some `x` bit is set; directories and devices `EACCES`) and a
/// regular file. Kernel-internal callers (init) have root credentials.
///
/// Returns a read-only file, or `ENOENT`, `EACCES`, ...
fn kernel_open_exec(path: &[u8]) -> KernelResult<FileRef> {
    let p = namei::kern_path(path, LookupFlags::open())?;
    open_exec(p)
}

/// The checks and open of [`kernel_open_exec`] on a dentry already looked up
/// (`execveat`: relative to a dirfd, the dirfd's own file, or a final
/// symlink not followed, which is `ELOOP` like Linux's `may_open`).
fn open_exec(path: Path) -> KernelResult<FileRef> {
    let dentry = path.dentry.clone();
    let inode = dentry.get_inode().ok_or(KernelError::NotFound)?;
    if inode.mode().is_symlink() {
        return Err(KernelError::TooManySymlinks);
    }
    // may_open: no exec from a noexec mount (path_noexec)
    if inode.mode().is_file() && path.mnt.flags() & mount::MNT_NOEXEC != 0 {
        return Err(KernelError::PermissionDenied);
    }
    crate::task::with_current_cred(|c| dac::may_open(c, &inode, MAY_EXEC, fflags::O_RDONLY))?;
    if !inode.mode().is_file() {
        return Err(KernelError::PermissionDenied);
    }
    let f_op = inode.i_fop();
    File::try_alloc(dentry, Some(path.mnt.clone()), fflags::O_RDONLY, f_op)
}

/// bprm->filename for execveat: the path itself when absolute or from
/// the current directory, else "/dev/fd/N" with "/path" if not empty
fn exec_name(dirfd: i32, path: &[u8]) -> Vec<u8> {
    if dirfd == AT_FDCWD || path.first() == Some(&b'/') {
        return path.to_vec();
    }
    let mut name = alloc::format!("/dev/fd/{dirfd}").into_bytes();
    if !path.is_empty() {
        name.push(b'/');
        name.extend_from_slice(path);
    }
    name
}

/// The dentry execveat runs: `path` from dirfd (or the current
/// directory, or the root if absolute), or with AT_EMPTY_PATH and an
/// empty path dirfd's own file
fn exec_lookup(dirfd: i32, path: &[u8], flags: i32) -> KernelResult<crate::fs::Path> {
    use crate::fs::namei::{LookupFlags, filename_lookup};
    filename_lookup(dirfd, path, LookupFlags::at(flags))
}

/// A thread of group `tgid` other than `tid` that an exec by `tid`
/// still waits for (Linux de_thread: notify_count, dropped at each
/// thread's release_task, then the leader's exit_state): any other
/// thread still listed, a traced zombie until its tracer releases it,
/// but the leader once it is a zombie
fn exec_waits(me: &Task) -> bool {
    TASKLIST
        .read()
        .threads(me.pid)
        .any(|u| !core::ptr::eq(u.task, me) && !(u.leader && u.is_zombie()))
}

/// After de_thread: `caller` is the only thread of its group left
/// running and becomes its leader, taking the old leader's place (Linux de_thread:
/// its parent, exit signal and start time); the exited threads are
/// removed from the table and returned, to be released by the caller
/// after TASKLIST
fn take_leadership(caller: &Task) -> Vec<TaskRef> {
    let (tgid, tid) = (caller.pid, caller.tid());
    // Room made before the write lock (nothing allocates under
    // TASKLIST): each thread of the group may be a removed zombie;
    // again if the group grew
    let mut room = TASKLIST.read().threads(tgid).count();
    let (mut zombies, mut gone, mut table) = loop {
        let zombies: Vec<TaskRef> = Vec::with_capacity(room);
        let gone: Vec<TaskRef> = Vec::with_capacity(room);
        let table = TASKLIST.write();
        let n = table.threads(tgid).count();
        if n <= room {
            break (zombies, gone, table);
        }
        drop(table);
        room = n;
    };
    let Some(l) = table.get(tgid).filter(|l| l.leader) else {
        drop(table);
        return gone;
    };
    let ltid = l.task.tid();
    if ltid == tid {
        drop(table);
        return gone;
    }
    let (start, ucounts) = (l.task.start_time(), l.ucounts());
    for t in table.threads(tgid) {
        if t.task.tid() != tid && t.is_zombie() {
            zombies.push(task_ref(t.task));
        }
    }
    // exchange_tids first (Linux de_thread: the caller takes the
    // leader's tid and pid, the old leader its own, then release_task of
    // the old leader), while both are listed: the leader's pid moves
    // straight from one task to the other, so an RCU reader of it always
    // finds one of them
    let me = table.view(caller).map(|v| task_ref(v.task));
    let old = zombies.iter().find(|t| t.tid() == ltid).cloned();
    if let (Some(me), Some(l)) = (&me, &old) {
        // Each takes the other's struct pid (Linux exchange_tids:
        // rcu_assign_pointer of thread_pid), the replaced references
        // dropped a grace period later
        let (a, b) = (
            me.thread_pid.get_protected(&table),
            l.thread_pid.get_protected(&table),
        );
        me.thread_pid.replace(b.clone(), &mut table).defer_put();
        l.thread_pid.replace(a.clone(), &mut table).defer_put();
        let pids = (b, a);
        // The pid hash names each by its new number (hlist_replace_rcu)
        if let Some(p) = &pids.0 {
            p.set_task(Some(me), &mut table);
        }
        if let Some(p) = &pids.1 {
            p.set_task(Some(l), &mut table);
        }
        // Its real parent is the old leader's already: threads share it
        // (fork copies it, `adopt` moves them all)
        debug_assert!(core::ptr::eq(me.parent_ptr(), l.parent_ptr()));
        l.set_tid(tid);
        me.set_tid(ltid);
        // The old leader's RLIMIT_NPROC charge goes with it; the caller
        // keeps its own as the process's
        ucounts.dec(crate::task::Ucount::Nproc, 1);
    }
    // Their numbers go back only once the caller holds the leader's
    // pid and heads its group and session (Linux de_thread:
    // exchange_tids and transfer_pid first, free_pid when no task uses
    // a pid in any role): the leader's pid may be the group's or the
    // session's, which a removed thread still names
    let removed = gone.len();
    // A tracer or parent waiting for the old leader rechecks (Linux
    // de_thread: __wake_up_parent(leader, leader->parent) under
    // tasklist_lock, before its silent release)
    if let Some(l) = &old
        && let Some(v) = table.view(l)
        && let Some(p) = v.tracer().or_else(|| v.real_parent())
    {
        crate::signal::notify::wake_up_parent(p);
    }
    for z in zombies.drain(..) {
        table.unhash(&z, false);
        gone.push(z);
    }
    let Some(me) = me else {
        for t in &gone[removed..] {
            table.release_pids(t);
            table.detach_thread_pid(t);
        }
        drop(table);
        return gone;
    };
    if old.is_none() {
        me.set_tid(ltid);
    }
    // The new leader takes the old one's place among its parent's
    // children (tracer and parent links are task references: nothing
    // else names the old tid) and leads the group; the zombies left
    // its thread list as they were unhashed (Linux release_task)
    table.link_child(&me);
    if let Some(mut m) = table.get_mut(ltid) {
        m.leader = true;
        // Linux de_thread: the new leader's exit signal is SIGCHLD
        m.exit_signal = crate::signal::ExitSignal::SIGCHLD;
        m.task.start_time.store(start, Ordering::Relaxed);
    }
    // ... and its place on the group's and session's lists (Linux
    // de_thread: transfer_pid PIDTYPE_PGID, PIDTYPE_SID)
    table.attach_pids(&me);
    // Then the removed threads' numbers no task uses go back: the
    // caller's old one, now the old leader's, and exited threads' own
    for t in &gone[removed..] {
        table.release_pids(t);
        table.detach_thread_pid(t);
    }
    drop(table);
    gone
}

/// Replace current task's address space and jump to new entry point
///
/// This is used by execve to replace the current process image (Linux
/// exec_mmap): the task switches to `mm` first, then drops its user
/// reference on the old address space. That tears it down only if
/// nothing else uses it -- a vfork parent or other CLONE_VM threads keep
/// it alive. The function never returns.
///
/// `mm`'s top-level table is loaded here. `syscall_nr` is the exec
/// syscall's number, kept in the new frame (Linux start_thread),
/// u64::MAX for an exec from the kernel.
fn exec_replace_image(
    mm: crate::mm::MmRef,
    entry_point: u64,
    user_sp: u64,
    ident: crate::task::exec::ExecIdentity,
    guard: crate::signal::CredGuard,
    syscall_nr: u64,
) -> ! {
    let me = current();
    let new = mm.arc().clone();

    // Release any held PI futexes and robust-list entries while the old
    // address space is still active, then reset PI exit state for the new image
    // (Linux `exec_mm_release` -> `futex_exec_release`).
    crate::task::futex::futex_exec_release(&me);

    // The new mm, name, dumpability, personality and staged creds
    // together (Linux `exec_mmap`, `__set_task_comm`, `set_dumpable`,
    // `commit_creds`), under `cred_guard_mutex` and `exec_update_lock`
    // so no reader sees the new creds with the old mm or dumpability,
    // and `commit_creds` never touches a vfork parent's shared mm
    let old = guard.exec_update(|| {
        let old = {
            let mut table = TASKLIST.write();
            let task = table.view_mut(&me);
            let mut task = task.expect("exec: current task not in the task table");
            task.pgd = new.pgd();
            new.set_dumpable(ident.dumpable);
            // A new execution domain (Linux de_thread): SIGCHLD; clear
            // dangerous personality flags on set-id/cap-gaining exec,
            // and clear pdeath_signal on secure exec or cred raise
            task.exit_signal = crate::signal::ExitSignal::SIGCHLD;
            me.clear_personality(ident.per_clear);
            if ident.secure || ident.creds_raised {
                me.set_pdeath_signal(None);
            }
            // The mm and name change as one under task_lock (Linux
            // exec_mmap, __set_task_comm): a reader sees both or neither
            let mut a = task.task.task_lock();
            a.set_comm(ident.name);
            a.set_mm(Some(mm))
        };
        // SAFETY: the task itself, under cred_guard and exec_update
        unsafe { me.set_cred(ident.cred) };
        old
    });

    // Leave the old tables before releasing them: their frames may be
    // reused at once by another CPU
    if let Some(old_mm) = &old
        && let Some(sig) = me.signal()
    {
        sig.record_maxrss(old_mm.hiwater_rss());
    }
    crate::task::sched::exec_mm(&new);
    drop(new);
    drop(old);
    // Wake a waiting vfork parent only after switching away from its mm
    // (Linux `exec_mmap` -> `mm_release`)
    crate::task::fork::signal_vfork_done();
    drop(guard);

    // Get kernel stack for syscall/interrupt return (immutable field on Task)
    let kstack_top = me.kstack_top;

    // Jump to user mode at the new entry point
    // This function never returns
    // SAFETY: the new address space, entry point, user stack, and kernel
    // stack top are fully initialized and all locks/guards were dropped.
    unsafe {
        CurrentArch::jump_to_user(entry_point, user_sp, kstack_top, syscall_nr);
    }
}

#[cfg(test)]
mod tests {
    use super::{PAGE_SIZE, highest_gap};

    const P: u64 = PAGE_SIZE;

    #[test]
    fn gap_below_nested() {
        // B nests in A: the page under the top is inside A
        let mut s = [(P, 11 * P), (2 * P, 3 * P)];
        assert_eq!(highest_gap(&mut s, 11 * P, 0), Some(0));
    }

    #[test]
    fn gap_at_top() {
        let mut s = [(P, 2 * P), (4 * P, 5 * P)];
        assert_eq!(highest_gap(&mut s, 8 * P, 0), Some(7 * P));
    }

    #[test]
    fn gap_between() {
        let mut s = [(P, 2 * P), (3 * P, 9 * P), (4 * P, 5 * P)];
        assert_eq!(highest_gap(&mut s, 9 * P, P), Some(2 * P));
    }

    #[test]
    fn gap_none() {
        let mut s = [(P, 4 * P), (2 * P, 9 * P)];
        assert_eq!(highest_gap(&mut s, 9 * P, P), None);
        assert_eq!(highest_gap(&mut [], P, P), None);
    }

    #[test]
    fn gap_span_above_top() {
        let mut s = [(2 * P, 3 * P), (10 * P, 12 * P)];
        assert_eq!(highest_gap(&mut s, 8 * P, 0), Some(7 * P));
    }
}
