//! read/write family (Linux fs/read_write.c): read, write, lseek,
//! pread64, pwrite64 and the shared core used by the vectored calls

use crate::fs::FileRef;
use crate::fs::{File, KernelError, RwFlags};
use crate::uaccess::{UserPtr, access_ok};
use crate::util::error::KernelResult;

use super::iov_iter::{IovDest, IovSource};

use super::iov::IoVec;
use super::syscall::{MAX_RW_COUNT, current_fd_table};
use crate::task::Fd;
use crate::task::fdtable::UnusedFd;

/// The current task's file at `fd`, or EBADF, a path-only (O_PATH)
/// one included (Linux fget/fdget): the fd table lock is dropped before
/// return
pub fn fget(fd: Fd) -> Result<FileRef, KernelError> {
    fget_raw(fd).and_then(|f| {
        if f.is_path() {
            Err(KernelError::BadFd)
        } else {
            Ok(f)
        }
    })
}

/// As `fget`, a path-only file too (Linux fget_raw/fdget_raw): for the
/// calls that only need where the file is (fstat, fstatfs, fchdir)
pub fn fget_raw(fd: Fd) -> Result<FileRef, KernelError> {
    current_fd_table().lock().get(fd).ok_or(KernelError::BadFd)
}

/// Reserve the current task's lowest free descriptor, FD_CLOEXEC from
/// `flags` (Linux get_unused_fd_flags): EMFILE at RLIMIT_NOFILE, ENOMEM
/// if the table cannot grow
pub fn get_unused_fd_flags(flags: u32) -> Result<UnusedFd, KernelError> {
    get_unused_fd_nofile(flags, super::syscall::get_nofile_limit())
}

/// A free descriptor below `nofile`, reserved (Linux
/// __get_unused_fd_flags): EMFILE, ENOMEM
pub fn get_unused_fd_nofile(flags: u32, nofile: u64) -> Result<UnusedFd, KernelError> {
    UnusedFd::alloc(current_fd_table(), 0, flags, nofile)
}

/// Install `file` at the current task's lowest free descriptor with fd
/// flags `flags` (Linux get_unused_fd_flags + fd_install): EMFILE past
/// RLIMIT_NOFILE, ENOMEM if the table cannot grow
pub fn fd_install(file: FileRef, flags: u32) -> Result<Fd, KernelError> {
    Ok(get_unused_fd_flags(flags)?.install(file))
}

/// Bytes the segments cover, capped at MAX_RW_COUNT
pub fn seg_len(segs: &[IoVec]) -> usize {
    let total = segs
        .iter()
        .fold(0usize, |t, s| t.saturating_add(s.iov_len as usize));
    total.min(MAX_RW_COUNT)
}

/// Read from `file` into `segs` at `at` (None: the file position)
/// (Linux vfs_readv)
pub fn file_readv(
    file: &File,
    segs: &[IoVec],
    at: Option<u64>,
    flags: RwFlags,
) -> Result<usize, KernelError> {
    file.read_iter(&mut IovDest::user(segs, MAX_RW_COUNT), at, flags)
}

/// Write `segs` to `file` as one write (see `File::write_iter`).
/// `flags` must already be resolved via [`File::resolve_rw_flags`].
pub fn file_writev(
    file: &File,
    segs: &[IoVec],
    at: Option<u64>,
    flags: RwFlags,
) -> Result<usize, KernelError> {
    file.write_iter(&mut IovSource::user(segs, MAX_RW_COUNT), at, flags)
}

/// Files with a position (regular, block device)
fn reads_fully(file: &File) -> bool {
    file.get_inode()
        .is_some_and(|i| i.mode().is_file() || i.mode().is_blkdev())
}

/// Linux rw_verify_area: on a file with a position (regular, block
/// device), `pos + count` must stay a valid offset (EINVAL)
pub fn verify_area(file: &File, at: Option<u64>, count: usize) -> Result<(), KernelError> {
    if !reads_fully(file) {
        return Ok(());
    }
    let pos = at.unwrap_or_else(|| file.get_pos());
    match pos.checked_add(count as u64) {
        Some(end) if end <= i64::MAX as u64 => Ok(()),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// errno for a failed read/write: no access is EBADF, a missing op is
/// ESPIPE for positioned I/O and EINVAL otherwise (EOPNOTSUPP stays for
/// RWF_NOWAIT)
fn rw_err(e: KernelError, at: Option<u64>, flags: RwFlags) -> KernelError {
    match e {
        KernelError::PermissionDenied => KernelError::BadFd,
        KernelError::OperationNotSupported if !flags.nowait() => match at {
            Some(_) => KernelError::IllegalSeek,
            None => KernelError::InvalidArgument,
        },
        e => e,
    }
}

/// Read from `fd` into `segs` at `at`, or at the file position (under
/// f_pos_lock, Linux fdget_pos) when None (Linux vfs_read, vfs_readv).
/// `vectored` (readv, preadv, preadv2: Linux vfs_readv): nothing to
/// read is 0 once the file is known readable, before the flags or the
/// file's read are looked at
pub fn do_readv(
    fd: Fd,
    segs: &[IoVec],
    at: Option<u64>,
    flags: RwFlags,
    vectored: bool,
) -> KernelResult<usize> {
    let file = fget(fd)?;
    if at.is_some() && !file.f_mode().contains(crate::fs::FMode::PREAD) {
        return Err(KernelError::IllegalSeek);
    }
    if vectored && seg_len(segs) == 0 {
        return if file.is_readable() {
            Ok(0)
        } else {
            Err(KernelError::BadFd)
        };
    }
    if file.is_dir() {
        return Err(KernelError::IsDirectory);
    }
    let _pos = at.is_none().then(|| file.pos_lock());
    verify_area(&file, at, seg_len(segs))?;
    let flags = file.resolve_rw_flags(flags);
    file_readv(&file, segs, at, flags).map_err(|e| rw_err(e, at, flags))
}

/// Write `segs` to `fd` as one write at `at`, or at the file position
/// (under f_pos_lock) when None (Linux vfs_write, vfs_writev); `flags`
/// carries per-call `RWF_*` flags (`APPEND`/`NOAPPEND` resolved once against
/// `O_APPEND`); `vectored` as for `do_readv`
pub fn do_writev(
    fd: Fd,
    segs: &[IoVec],
    at: Option<u64>,
    flags: RwFlags,
    vectored: bool,
) -> KernelResult<usize> {
    let file = fget(fd)?;
    if at.is_some() && !file.f_mode().contains(crate::fs::FMode::PWRITE) {
        return Err(KernelError::IllegalSeek);
    }
    if vectored && seg_len(segs) == 0 {
        return if file.is_writable() {
            Ok(0)
        } else {
            Err(KernelError::BadFd)
        };
    }
    if file.is_dir() {
        return Err(KernelError::IsDirectory);
    }
    let _pos = at.is_none().then(|| file.pos_lock());
    verify_area(&file, at, seg_len(segs))?;
    let flags = file.resolve_rw_flags(flags);
    file_writev(&file, segs, at, flags).map_err(|e| rw_err(e, at, flags))
}

/// One user buffer as a segment, cut to MAX_RW_COUNT, after the EFAULT
/// check (Linux import_ubuf)
pub fn import_ubuf(buf: UserPtr<u8>, count: u64) -> Result<[IoVec; 1], KernelError> {
    let count = (count as usize).min(MAX_RW_COUNT);
    if !access_ok(buf.addr(), count) {
        return Err(KernelError::BadAddress);
    }
    Ok([IoVec {
        iov_base: buf.addr(),
        iov_len: count as u64,
    }])
}

/// Explicit offset of pread/pwrite: negative is EINVAL
pub(super) fn pos_arg(offset: i64) -> KernelResult<u64> {
    u64::try_from(offset).map_err(|_| KernelError::InvalidArgument)
}

/// sys_read - read from a file descriptor
pub fn sys_read(fd: Fd, buf: UserPtr<u8>, count: u64) -> KernelResult<usize> {
    do_readv(fd, &import_ubuf(buf, count)?, None, RwFlags::empty(), false)
}

/// sys_write - write to a file descriptor
pub fn sys_write(fd: Fd, buf: UserPtr<u8>, count: u64) -> KernelResult<usize> {
    do_writev(fd, &import_ubuf(buf, count)?, None, RwFlags::empty(), false)
}

/// sys_pread64 - read at an offset without moving the file position
pub fn sys_pread64(fd: Fd, buf: UserPtr<u8>, count: u64, offset: i64) -> KernelResult<usize> {
    let at = pos_arg(offset)?;
    do_readv(
        fd,
        &import_ubuf(buf, count)?,
        Some(at),
        RwFlags::empty(),
        false,
    )
}

/// sys_pwrite64 - write at an offset without moving the file position
/// (an O_APPEND file still appends, like Linux)
pub fn sys_pwrite64(fd: Fd, buf: UserPtr<u8>, count: u64, offset: i64) -> KernelResult<usize> {
    let at = pos_arg(offset)?;
    do_writev(
        fd,
        &import_ubuf(buf, count)?,
        Some(at),
        RwFlags::empty(),
        false,
    )
}

/// sys_lseek - reposition the file offset (under f_pos_lock)
pub fn sys_lseek(fd: Fd, offset: i64, whence: i32) -> KernelResult<u64> {
    let file = fget(fd)?;
    if !file.f_mode().contains(crate::fs::FMode::LSEEK) {
        return Err(KernelError::IllegalSeek);
    }
    let _pos = file.pos_lock();
    file.lseek(offset, whence).map_err(|e| match e {
        KernelError::OperationNotSupported => KernelError::IllegalSeek,
        e => e,
    })
}
