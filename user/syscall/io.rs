//! Descriptor I/O, polling, splicing, AIO and io_uring

use crate::arch::*;
use crate::arg::{list_mut, words};
use crate::buf::{Dst, IoIn, IoOut, Src};
use crate::cmd::{Deep, Fcntl, Ioctl, Kind};
use crate::types::*;

#[inline(always)]
pub fn sys_write(fd: u64, buf: impl Src) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_WRITE, fd, ptr, len) }
}

#[inline(always)]
pub fn sys_read(fd: u64, buf: impl Dst) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_READ, fd, ptr, len) }
}

#[inline(always)]
pub fn sys_close(fd: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_CLOSE, fd) }
}

/// close_range(fd, max_fd, flags)
#[inline(always)]
pub fn sys_close_range(fd: u32, max_fd: u32, flags: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe {
        syscall!(
            SYS_CLOSE_RANGE,
            u64::from(fd),
            u64::from(max_fd),
            u64::from(flags)
        )
    }
}

#[inline(always)]
pub fn sys_dup3(oldfd: i32, newfd: i32, flags: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_DUP3, oldfd, newfd, flags) }
}

#[inline(always)]
pub fn sys_lseek(fd: i32, offset: i64, whence: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_LSEEK, fd, offset, whence) }
}

#[inline(always)]
pub fn sys_readv(fd: u64, iov: &mut [IoOut<'_>]) -> i64 {
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_READV, fd, iov.as_mut_ptr(), iov.len()) }
}

#[inline(always)]
pub fn sys_writev(fd: u64, iov: &[IoIn<'_>]) -> i64 {
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_WRITEV, fd, iov.as_ptr(), iov.len()) }
}

#[inline(always)]
pub fn sys_pread64(fd: i32, buf: impl Dst, offset: i64) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_PREAD64, fd, ptr, len, offset) }
}

#[inline(always)]
pub fn sys_pwrite64(fd: i32, buf: impl Src, offset: i64) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_PWRITE64, fd, ptr, len, offset) }
}

#[inline(always)]
pub fn sys_preadv(fd: i32, iov: &mut [IoOut<'_>], offset: i64) -> i64 {
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_PREADV, fd, iov.as_mut_ptr(), iov.len(), offset) }
}

#[inline(always)]
pub fn sys_pwritev(fd: i32, iov: &[IoIn<'_>], offset: i64) -> i64 {
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_PWRITEV, fd, iov.as_ptr(), iov.len(), offset) }
}

#[inline(always)]
pub fn sys_preadv2(fd: i32, iov: &mut [IoOut<'_>], offset: i64, flags: i32) -> i64 {
    // Linux ABI: (fd, vec, vlen, pos_l, pos_h, flags), like glibc's LO_HI_LONG
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe {
        syscall!(
            SYS_PREADV2,
            fd,
            iov.as_mut_ptr(),
            iov.len(),
            offset,
            (offset as u64) >> 32,
            flags
        )
    }
}

#[inline(always)]
pub fn sys_pwritev2(fd: i32, iov: &[IoIn<'_>], offset: i64, flags: i32) -> i64 {
    // Linux ABI: (fd, vec, vlen, pos_l, pos_h, flags), like glibc's LO_HI_LONG
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe {
        syscall!(
            SYS_PWRITEV2,
            fd,
            iov.as_ptr(),
            iov.len(),
            offset,
            (offset as u64) >> 32,
            flags
        )
    }
}

#[inline(always)]
pub fn sys_getdents64(fd: u64, dirp: impl Dst) -> i64 {
    let (ptr, len) = dirp.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_GETDENTS64, fd, ptr, len) }
}

#[inline(always)]
pub fn sys_fcntl<K: Kind>(fd: i32, cmd: Fcntl<K>, arg: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the command takes (`Cmd::new`)
    unsafe { syscall!(SYS_FCNTL, fd, cmd.nr(), K::reg(arg)) }
}

#[inline(always)]
pub fn sys_ioctl<K: Kind>(fd: i32, cmd: Ioctl<K>, arg: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the command takes (`Cmd::new`)
    unsafe { syscall!(SYS_IOCTL, fd, cmd.nr(), K::reg(arg)) }
}

/// ioctl with a structure that points to more memory
///
/// # Safety
/// The memory `arg` points to is as large as `arg` says and stays valid, with
/// no reference to what the kernel writes, until the kernel is done with it.
#[inline(always)]
pub unsafe fn sys_ioctl_deep<T>(fd: i32, cmd: Ioctl<Deep<T>>, arg: &mut T) -> i64 {
    // SAFETY: the caller's
    unsafe { syscall!(SYS_IOCTL, fd, cmd.nr(), arg) }
}

/// dup(oldfd)
#[inline(always)]
pub fn sys_dup(oldfd: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_DUP, oldfd) }
}

/// eventfd2(initval, flags) - create eventfd with flags
#[inline(always)]
pub fn sys_eventfd2(initval: u32, flags: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_EVENTFD2, initval, flags) }
}

/// signalfd4(fd, mask, sizemask, flags) - create/update signalfd
#[inline(always)]
pub fn sys_signalfd4(fd: i32, mask: &u64, sizemask: usize, flags: i32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes; it refuses any size but 8
    unsafe { syscall!(SYS_SIGNALFD4, fd, mask, sizemask, flags) }
}

/// epoll_create1(flags) - create an epoll instance with flags (EPOLL_CLOEXEC)
#[inline(always)]
pub fn sys_epoll_create1(flags: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_EPOLL_CREATE1, flags) }
}

/// epoll_ctl(epfd, op, fd, event) - control an epoll instance
#[inline(always)]
pub fn sys_epoll_ctl(epfd: i32, op: i32, fd: i32, event: Option<&EpollEvent>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_EPOLL_CTL, epfd, op, fd, event) }
}

/// epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize) - wait with signal mask
#[inline(always)]
pub fn sys_epoll_pwait(
    epfd: i32,
    events: &mut [EpollEvent],
    timeout: i32,
    sigmask: Option<&u64>,
    sigsetsize: usize,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes; it refuses
    // any mask size but 8
    unsafe {
        syscall!(
            SYS_EPOLL_PWAIT,
            epfd,
            events.as_mut_ptr(),
            events.len(),
            timeout,
            sigmask,
            sigsetsize
        )
    }
}

/// epoll_pwait2(epfd, events, maxevents, timeout, sigmask, sigsetsize) - wait with timespec timeout
#[inline(always)]
pub fn sys_epoll_pwait2(
    epfd: i32,
    events: &mut [EpollEvent],
    timeout: Option<&Timespec>,
    sigmask: Option<&u64>,
    sigsetsize: usize,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes; it refuses
    // any mask size but 8
    unsafe {
        syscall!(
            SYS_EPOLL_PWAIT2,
            epfd,
            events.as_mut_ptr(),
            events.len(),
            timeout,
            sigmask,
            sigsetsize
        )
    }
}

#[inline(always)]
pub fn sys_pipe2(pipefd: &mut [i32; 2], flags: u32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_PIPE2, pipefd, flags) }
}

#[inline(always)]
pub fn sys_ppoll(
    fds: &mut [PollFd],
    timeout: Option<&mut Timespec>,
    sigmask: Option<&u64>,
    sigsetsize: usize,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes; it refuses
    // any mask size but 8
    unsafe {
        syscall!(
            SYS_PPOLL,
            list_mut(fds),
            fds.len(),
            timeout,
            sigmask,
            sigsetsize
        )
    }
}

#[inline(always)]
pub fn sys_pselect6(
    nfds: i32,
    readfds: Option<&mut [u64]>,
    writefds: Option<&mut [u64]>,
    exceptfds: Option<&mut [u64]>,
    timeout: Option<&mut Timespec>,
) -> i64 {
    let sets = [readfds, writefds, exceptfds].map(|s| words(s, nfds));
    // SAFETY: live references to what the kernel reads and writes, of
    // `nfds` bits each
    unsafe { syscall!(SYS_PSELECT6, nfds, sets[0], sets[1], sets[2], timeout, 0u64) }
}

#[inline(always)]
pub fn sys_sendfile(out_fd: i32, in_fd: i32, offset: Option<&mut i64>, count: usize) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SENDFILE, out_fd, in_fd, offset, count) }
}

#[inline(always)]
pub fn sys_splice(
    fd_in: i32,
    off_in: Option<&mut i64>,
    fd_out: i32,
    off_out: Option<&mut i64>,
    len: usize,
    flags: u32,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SPLICE, fd_in, off_in, fd_out, off_out, len, flags) }
}

#[inline(always)]
pub fn sys_tee(fd_in: i32, fd_out: i32, len: usize, flags: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_TEE, fd_in, fd_out, len, flags) }
}

/// vmsplice of a pipe's write end: memory into the pipe
#[inline(always)]
pub fn sys_vmsplice(fd: i32, iov: &[IoIn<'_>], flags: u32) -> i64 {
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_VMSPLICE, fd, iov.as_ptr(), iov.len(), flags) }
}

/// vmsplice of a pipe's read end: the pipe's data into memory
#[inline(always)]
pub fn sys_vmsplice_read(fd: i32, iov: &mut [IoOut<'_>], flags: u32) -> i64 {
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_VMSPLICE, fd, iov.as_mut_ptr(), iov.len(), flags) }
}

#[inline(always)]
pub fn sys_copy_file_range(
    fd_in: i32,
    off_in: Option<&mut u64>,
    fd_out: i32,
    off_out: Option<&mut u64>,
    len: usize,
    flags: u32,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe {
        syscall!(
            SYS_COPY_FILE_RANGE,
            fd_in,
            off_in,
            fd_out,
            off_out,
            len,
            flags
        )
    }
}
