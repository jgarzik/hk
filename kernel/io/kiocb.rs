//! Shared async I/O (`kiocb`) preparation helpers for Linux AIO and `io_uring`.
//!
//! Centralizes the duplicated request-preparation logic shared between
//! `io/aio/rw.rs` and `io/io_uring/rw.rs`:
//! - Direct/async I/O page pinning (`pin`)
//! - Single-buffer and vectored user memory import (`import_single`, `import_iovec`, `import`)
//! - `RWF_*` flag validation and resolution against `File::iocb_flags`
//! - File access mode (`FMode::READ` / `FMode::WRITE`) and file-kind checks
//!   (bounded regular/bdev, positioned files, async `O_DIRECT`, and `iopoll`)
//! - Mapping kernel-internal restart error codes to `EINTR` (`restart_to_eintr`)

use alloc::vec::Vec;

use crate::fs::FMode;
use crate::fs::file::{File, RwFlags};
use crate::fs::iov::IoVec;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::mm::vma::gup::PinnedPages;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

// =============================================================================
// User Buffer / IoVec Import
// =============================================================================

/// Import a single user buffer `[addr, addr + len)` as a 1-element `Vec<IoVec>`
/// (Linux `import_ubuf`).
pub fn import_single(addr: u64, len: u64) -> KernelResult<Vec<IoVec>> {
    let seg = crate::fs::io::import_ubuf(UserPtr::new(addr), len)?;
    crate::util::kmem::try_to_vec(&seg)
}

/// Import `nr_segs` user `IoVec` descriptors at `addr`, validating count and
/// clamping total length to `MAX_RW_COUNT` (Linux `__import_iovec`).
pub fn import_iovec(addr: u64, nr_segs: u64) -> KernelResult<Vec<IoVec>> {
    let n = i32::try_from(nr_segs).map_err(|_| KernelError::InvalidArgument)?;
    crate::fs::iov::import_iovec(UserPtr::new(addr), n)
}

/// Import either a vectored `IoVec` array (`vectored == true`) or a single
/// user buffer (`vectored == false`) into a validated `Vec<IoVec>`.
pub fn import(addr: u64, len_or_nr: u64, vectored: bool) -> KernelResult<Vec<IoVec>> {
    if vectored {
        import_iovec(addr, len_or_nr)
    } else {
        import_single(addr, len_or_nr)
    }
}

// =============================================================================
// Page Pinning for Async / Direct I/O
// =============================================================================

/// Pin the user pages backing `segs` for a read from the file (`write == false`,
/// pages marked dirty on unpin) or a write to the file (`write == true`)
/// (Linux `iov_iter_extract_pages`): short at the first page that cannot be
/// pinned, or its error if none could be pinned.
pub fn pin(segs: &[IoVec], write: bool) -> KernelResult<PinnedPages> {
    let max = crate::fs::syscall::MAX_RW_COUNT;
    if write {
        let mut it = IovSource::user(segs, max);
        let n = it.npages(usize::MAX);
        it.get_pages(n, 0, 0)
    } else {
        let mut it = IovDest::user(segs, max);
        let n = it.npages(usize::MAX);
        let mut pp = it.get_pages(n, 0, 0)?;
        pp.set_dirty();
        Ok(pp)
    }
}

// =============================================================================
// RWF_* Flag Preparation
// =============================================================================

/// Validate raw user `RWF_*` flags (`EOPNOTSUPP` for unknown or unsupported
/// bits, `EINVAL` for `RWF_APPEND | RWF_NOAPPEND`, `RWF_SYNC` implies
/// `RWF_DSYNC`; Linux `kiocb_set_rw_flags`).
pub fn check_rw_flags(raw_rw_flags: i32) -> KernelResult<RwFlags> {
    crate::fs::iov::rwf_check(raw_rw_flags)
}

/// Combine per-file `f_iocb` flags with per-request `RWF_*` flags, letting
/// `RWF_APPEND` / `RWF_NOAPPEND` override `O_APPEND` (Linux `init_sync_kiocb`
/// + `kiocb_set_rw_flags`).
#[inline]
pub fn resolve_flags(file_flags: RwFlags, req_flags: RwFlags) -> RwFlags {
    RwFlags::resolve(file_flags, req_flags)
}

/// Validate `raw_rw_flags` and resolve them against `file`'s `f_iocb` flags.
pub fn prep_rw_flags(file: &File, raw_rw_flags: i32) -> KernelResult<RwFlags> {
    let rwf = check_rw_flags(raw_rw_flags)?;
    Ok(file.resolve_rw_flags(rwf))
}

/// Validate `RwFlags::HIPRI` against whether the caller supports polled I/O
/// (`iopoll`):
/// - When `iopoll == true`, requires an async-DIO-capable file with
///   `FMode::CAN_IOPOLL` (else `EOPNOTSUPP`) and sets `RwFlags::HIPRI`.
/// - When `iopoll == false`, rejects `RwFlags::HIPRI` with `EINVAL`.
pub fn check_iopoll_flags(file: &File, mut flags: RwFlags, iopoll: bool) -> KernelResult<RwFlags> {
    if iopoll {
        if !can_iopoll(file) {
            return Err(KernelError::OperationNotSupported);
        }
        flags |= RwFlags::HIPRI;
    } else if flags.contains(RwFlags::HIPRI) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(flags)
}

// =============================================================================
// Mode & File-Kind Checks
// =============================================================================

/// Verify `fmode` permits reading (`write == false`) or writing (`write == true`),
/// returning `EBADF` otherwise.
#[inline]
pub const fn check_fmode(fmode: FMode, write: bool) -> KernelResult<()> {
    let required = if write { FMode::WRITE } else { FMode::READ };
    if fmode.contains(required) {
        Ok(())
    } else {
        Err(KernelError::BadFd)
    }
}

/// Verify `file` is opened for reading (`write == false`) or writing
/// (`write == true`), returning `EBADF` otherwise.
#[inline]
pub fn check_file_mode(file: &File, write: bool) -> KernelResult<()> {
    check_fmode(file.f_mode(), write)
}

/// True if `file` is a regular file or block device whose blocking work is
/// bounded (Linux `io_wq_acct`: `unbound_nonreg_file` otherwise).
pub fn is_bounded_file(file: &File) -> bool {
    file.get_inode()
        .is_some_and(|i| i.mode().is_file() || i.mode().is_blkdev())
}

/// True if `file` has a seekable/addressed position (regular file, block
/// device, or character device); streams (pipe, socket, eventfd) ignore `ki_pos`.
pub fn is_positioned_file(file: &File) -> bool {
    file.get_inode().is_some_and(|i| {
        let m = i.mode();
        m.is_file() || m.is_blkdev() || m.is_chrdev()
    })
}

/// Pure capability check for asynchronous `O_DIRECT` I/O on `(fmode, iocb_flags)`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pure FMode helper tested on host")
)]
#[inline]
pub const fn fmode_can_async_dio(fmode: FMode, iocb_flags: RwFlags) -> bool {
    iocb_flags.contains(RwFlags::DIRECT) && fmode.contains(FMode::CAN_ASYNC_DIO)
}

/// True if `file` can issue asynchronous `O_DIRECT` I/O (`O_DIRECT` set and
/// `FMode::CAN_ASYNC_DIO`).
#[inline]
pub fn can_async_dio(file: &File) -> bool {
    file.iocb_flags().contains(RwFlags::DIRECT) && file.can_async_dio()
}

/// Pure capability check for polled I/O (`iopoll`) on `(fmode, iocb_flags)`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "pure FMode helper tested on host")
)]
#[inline]
pub const fn fmode_can_iopoll(fmode: FMode, iocb_flags: RwFlags) -> bool {
    fmode_can_async_dio(fmode, iocb_flags) && fmode.contains(FMode::CAN_IOPOLL)
}

/// True if `file` supports polled I/O (`O_DIRECT`, `CAN_ASYNC_DIO`, and
/// `CAN_IOPOLL`).
#[inline]
pub fn can_iopoll(file: &File) -> bool {
    can_async_dio(file) && file.can_iopoll()
}

// =============================================================================
// Error Mapping
// =============================================================================

/// Map kernel-internal signal restart codes (`ERESTARTSYS`, `ERESTARTNOINTR`,
/// `ERESTARTNOHAND`, `ERESTART_RESTARTBLOCK`) to `EINTR`
/// (`KernelError::Interrupted`).
///
/// Individual AIO and `io_uring` requests cannot be restarted at syscall exit
/// (Linux `aio_rw_done` / `io_fixup_restart_res`).
#[inline]
pub const fn restart_to_eintr(err: KernelError) -> KernelError {
    match err {
        KernelError::RestartSys
        | KernelError::RestartNoIntr
        | KernelError::RestartNoHand
        | KernelError::RestartBlock => KernelError::Interrupted,
        other => other,
    }
}

// =============================================================================
// Host Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::syscall::{
        RWF_APPEND, RWF_ATOMIC, RWF_DONTCACHE, RWF_DSYNC, RWF_HIPRI, RWF_NOAPPEND, RWF_NOWAIT,
        RWF_SYNC,
    };

    #[test]
    fn restart_to_eintr_maps_all_restart_codes() {
        assert_eq!(
            restart_to_eintr(KernelError::RestartSys),
            KernelError::Interrupted
        );
        assert_eq!(
            restart_to_eintr(KernelError::RestartNoIntr),
            KernelError::Interrupted
        );
        assert_eq!(
            restart_to_eintr(KernelError::RestartNoHand),
            KernelError::Interrupted
        );
        assert_eq!(
            restart_to_eintr(KernelError::RestartBlock),
            KernelError::Interrupted
        );
        // Non-restart errors pass through unchanged
        assert_eq!(
            restart_to_eintr(KernelError::WouldBlock),
            KernelError::WouldBlock
        );
        assert_eq!(restart_to_eintr(KernelError::Io), KernelError::Io);
        assert_eq!(
            restart_to_eintr(KernelError::Canceled),
            KernelError::Canceled
        );
    }

    #[test]
    fn rw_flags_validation_and_resolution() {
        assert_eq!(check_rw_flags(0), Ok(RwFlags::empty()));

        let f = check_rw_flags(RWF_HIPRI | RWF_DSYNC | RWF_NOWAIT | RWF_APPEND).unwrap();
        assert!(f.contains(RwFlags::HIPRI));
        assert!(f.contains(RwFlags::DSYNC));
        assert!(f.contains(RwFlags::NOWAIT));
        assert!(f.contains(RwFlags::APPEND));
        assert!(!f.contains(RwFlags::SYNC));

        // RWF_SYNC implies RWF_DSYNC
        let sync = check_rw_flags(RWF_SYNC).unwrap();
        assert!(sync.contains(RwFlags::SYNC | RwFlags::DSYNC));

        // Conflicting APPEND + NOAPPEND is EINVAL
        assert_eq!(
            check_rw_flags(RWF_APPEND | RWF_NOAPPEND),
            Err(KernelError::InvalidArgument)
        );

        // Unknown or unsupported bits are EOPNOTSUPP
        assert_eq!(
            check_rw_flags(1 << 20),
            Err(KernelError::OperationNotSupported)
        );
        assert_eq!(
            check_rw_flags(RWF_ATOMIC),
            Err(KernelError::OperationNotSupported)
        );
        assert_eq!(
            check_rw_flags(RWF_DONTCACHE),
            Err(KernelError::OperationNotSupported)
        );

        // Resolution: file O_APPEND overridden by RWF_NOAPPEND
        let resolved = resolve_flags(RwFlags::DIRECT | RwFlags::APPEND, RwFlags::NOAPPEND);
        assert!(resolved.contains(RwFlags::DIRECT));
        assert!(!resolved.contains(RwFlags::APPEND));
        assert!(!resolved.contains(RwFlags::NOAPPEND));

        // Resolution: file O_DSYNC preserved with RWF_NOWAIT
        let resolved = resolve_flags(RwFlags::DIRECT | RwFlags::DSYNC, RwFlags::NOWAIT);
        assert!(resolved.contains(RwFlags::DIRECT | RwFlags::DSYNC | RwFlags::NOWAIT));
    }

    #[test]
    fn fmode_read_write_and_dio_iopoll_checks() {
        assert_eq!(check_fmode(FMode::READ, false), Ok(()));
        assert_eq!(check_fmode(FMode::READ, true), Err(KernelError::BadFd));
        assert_eq!(check_fmode(FMode::WRITE, true), Ok(()));
        assert_eq!(check_fmode(FMode::WRITE, false), Err(KernelError::BadFd));
        assert_eq!(check_fmode(FMode::READ | FMode::WRITE, false), Ok(()));
        assert_eq!(check_fmode(FMode::READ | FMode::WRITE, true), Ok(()));
        assert_eq!(check_fmode(FMode::PATH, false), Err(KernelError::BadFd));
        assert_eq!(check_fmode(FMode::PATH, true), Err(KernelError::BadFd));

        // Async DIO requires both O_DIRECT and FMode::CAN_ASYNC_DIO
        assert!(!fmode_can_async_dio(FMode::CAN_ASYNC_DIO, RwFlags::empty()));
        assert!(!fmode_can_async_dio(FMode::READ, RwFlags::DIRECT));
        assert!(fmode_can_async_dio(FMode::CAN_ASYNC_DIO, RwFlags::DIRECT));

        // IOPOLL requires async DIO + FMode::CAN_IOPOLL
        assert!(!fmode_can_iopoll(FMode::CAN_ASYNC_DIO, RwFlags::DIRECT));
        assert!(!fmode_can_iopoll(FMode::CAN_IOPOLL, RwFlags::DIRECT));
        assert!(fmode_can_iopoll(
            FMode::CAN_ASYNC_DIO | FMode::CAN_IOPOLL,
            RwFlags::DIRECT
        ));
    }
}
