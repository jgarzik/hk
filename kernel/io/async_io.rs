//! Shared async I/O preparation helpers for Linux AIO and `io_uring`.
//!
//! Centralizes the request-preparation logic shared between `io/aio/rw.rs`
//! and `io/io_uring/rw.rs`:
//! - Single-buffer and vectored user memory import (`import`)
//! - Direct/async I/O page pinning (`pin`)
//! - File access mode (`FMode::READ` / `FMode::WRITE`) and file-kind checks
//! - Mapping kernel-internal restart error codes to `EINTR` (`restart_to_eintr`)

use alloc::vec::Vec;

use crate::fs::FMode;
use crate::fs::file::{File, RwFlags};
use crate::fs::iov::IoVec;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::mm::vma::gup::PinnedPages;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

// User Buffer / IoVec Import

/// Import either a vectored `IoVec` array (`vectored == true`, Linux
/// `__import_iovec`) or a single user buffer (`vectored == false`, Linux
/// `import_ubuf`) into a validated `Vec<IoVec>`.
pub fn import(addr: u64, len_or_nr: u64, vectored: bool) -> KernelResult<Vec<IoVec>> {
    if vectored {
        let n = i32::try_from(len_or_nr).map_err(|_| KernelError::InvalidArgument)?;
        crate::fs::iov::import_iovec(UserPtr::new(addr), n)
    } else {
        let seg = crate::fs::io::import_ubuf(UserPtr::new(addr), len_or_nr)?;
        crate::util::kmem::try_to_vec(&seg)
    }
}

// Page Pinning for Async / Direct I/O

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

// Mode & File-Kind Checks

/// Verify `fmode` permits reading (`write == false`) or writing (`write == true`),
/// returning `EBADF` otherwise.
#[inline]
const fn check_fmode(fmode: FMode, write: bool) -> KernelResult<()> {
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

/// True if `file` can issue asynchronous `O_DIRECT` I/O (`O_DIRECT` set and
/// `FMode::CAN_ASYNC_DIO`).
#[inline]
pub fn can_async_dio(file: &File) -> bool {
    file.iocb_flags().contains(RwFlags::DIRECT) && file.can_async_dio()
}

/// True if `file` supports polled I/O (`O_DIRECT`, `CAN_ASYNC_DIO`, and
/// `CAN_IOPOLL`).
#[inline]
fn can_iopoll(file: &File) -> bool {
    can_async_dio(file) && file.can_iopoll()
}

// Error Mapping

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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn fmode_read_write_checks() {
        assert_eq!(check_fmode(FMode::READ, false), Ok(()));
        assert_eq!(check_fmode(FMode::READ, true), Err(KernelError::BadFd));
        assert_eq!(check_fmode(FMode::WRITE, true), Ok(()));
        assert_eq!(check_fmode(FMode::WRITE, false), Err(KernelError::BadFd));
        assert_eq!(check_fmode(FMode::READ | FMode::WRITE, false), Ok(()));
        assert_eq!(check_fmode(FMode::READ | FMode::WRITE, true), Ok(()));
        assert_eq!(check_fmode(FMode::PATH, false), Err(KernelError::BadFd));
        assert_eq!(check_fmode(FMode::PATH, true), Err(KernelError::BadFd));
    }
}
