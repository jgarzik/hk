//! Asynchronous I/O: native AIO and io_uring
//!
//! A request names memory the kernel uses after the submitting call has
//! returned, which no borrow covers. The address goes in where the request is
//! made, by an `unsafe` function; a request without one is safe, and so is
//! submitting either.

use crate::arch::*;
use crate::arg::{list_mut, list_ref};
use crate::types::*;
use core::cell::Cell;

/// `struct iocb`
#[repr(C)]
#[derive(Clone, Default, Debug)]
pub struct Iocb {
    pub data: u64,
    /// The kernel stores 0 here when it takes the request
    pub key: Cell<u32>,
    pub rw_flags: i32,
    opcode: u16,
    pub reqprio: i16,
    pub fildes: u32,
    buf: u64,
    nbytes: u64,
    pub offset: i64,
    pub reserved2: u64,
    pub flags: u32,
    pub resfd: u32,
}

impl Iocb {
    /// A request that names no memory
    pub fn new(op: u16, fd: i32, data: u64) -> Self {
        Self {
            data,
            opcode: op,
            fildes: fd.cast_unsigned(),
            ..Self::default()
        }
    }

    /// IOCB_CMD_POLL: wait for `events`
    pub fn poll(fd: i32, events: u64, data: u64) -> Self {
        Self {
            buf: events,
            ..Self::new(IOCB_CMD_POLL, fd, data)
        }
    }

    /// A request on `len` bytes (or iovecs) at `buf`
    ///
    /// # Safety
    /// The kernel may use the memory as `op` does from each submission of the
    /// request, or of a copy, until its event, or it refuses the request.
    pub unsafe fn mem(op: u16, fd: i32, buf: u64, len: u64, off: i64, data: u64) -> Self {
        Self {
            buf,
            nbytes: len,
            offset: off,
            ..Self::new(op, fd, data)
        }
    }

    /// Count its completion on the eventfd `efd` too (IOCB_FLAG_RESFD)
    pub fn notify(mut self, efd: i32) -> Self {
        self.flags |= IOCB_FLAG_RESFD;
        self.resfd = efd.cast_unsigned();
        self
    }
}

/// `struct io_event`
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct IoEvent {
    pub data: u64,
    pub obj: u64,
    pub res: i64,
    pub res2: i64,
}

/// `struct __aio_sigset`
#[repr(C)]
pub struct AioSigset<'a> {
    pub sigmask: Option<&'a u64>,
    /// 8, or the kernel refuses it
    pub sigsetsize: u64,
}

#[inline(always)]
pub fn sys_io_setup(nr_events: u32, ctx: &mut u64) -> i64 {
    // SAFETY: a live reference; the ring goes to a free range
    unsafe { syscall!(SYS_IO_SETUP, nr_events, ctx) }
}

/// # Safety
/// Nothing refers to the context's ring, which is unmapped.
#[inline(always)]
pub unsafe fn sys_io_destroy(ctx: u64) -> i64 {
    // SAFETY: the caller's contract
    unsafe { syscall!(SYS_IO_DESTROY, ctx) }
}

#[inline(always)]
pub fn sys_io_submit(ctx: u64, cbs: &[&Iocb]) -> i64 {
    // SAFETY: live requests, of whose fields the kernel writes only `key`;
    // the memory they name is `Iocb::mem`'s contract
    unsafe { syscall!(SYS_IO_SUBMIT, ctx, cbs.len(), list_ref(cbs)) }
}

#[inline(always)]
pub fn sys_io_cancel(ctx: u64, cb: &Iocb, res: Option<&mut IoEvent>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_IO_CANCEL, ctx, cb, res) }
}

#[inline(always)]
pub fn sys_io_getevents(
    ctx: u64,
    min_nr: i64,
    events: &mut [IoEvent],
    timeout: Option<&Timespec>,
) -> i64 {
    let n = events.len();
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_IO_GETEVENTS, ctx, min_nr, n, list_mut(events), timeout) }
}

#[inline(always)]
pub fn sys_io_pgetevents(
    ctx: u64,
    min_nr: i64,
    events: &mut [IoEvent],
    timeout: Option<&Timespec>,
    sig: Option<&AioSigset<'_>>,
) -> i64 {
    let (n, events) = (events.len(), list_mut(events));
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_IO_PGETEVENTS, ctx, min_nr, n, events, timeout, sig) }
}

/// io_uring submission queue entry (64 bytes)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoUringSqe {
    opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pad: [u64; 2],
}

impl IoUringSqe {
    /// A request that names no memory
    pub fn new(op: u8, fd: i32, user_data: u64) -> Self {
        Self {
            opcode: op,
            fd,
            user_data,
            ..Self::default()
        }
    }

    /// IORING_OP_ASYNC_CANCEL of the request(s) with `target` as user_data
    pub fn cancel(target: u64, user_data: u64) -> Self {
        Self {
            addr: target,
            ..Self::new(IORING_OP_ASYNC_CANCEL, -1, user_data)
        }
    }

    /// A request on `len` bytes (or iovecs) at `addr`; `off` is the file
    /// offset, or the second address of an operation that has one
    ///
    /// # Safety
    /// The kernel may use the memory as `op` does from each submission of the
    /// request, or of a copy, until its completion, or it refuses the request.
    /// A fixed buffer is the memory there at its registration.
    pub unsafe fn mem(op: u8, fd: i32, addr: u64, len: u32, off: u64, user_data: u64) -> Self {
        Self {
            off,
            addr,
            len,
            ..Self::new(op, fd, user_data)
        }
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        // SAFETY: plain fields that fill the 64 bytes
        unsafe { &*core::ptr::from_ref(self).cast() }
    }
}

const _: () = assert!(size_of::<IoUringSqe>() == 64 && size_of::<Iocb>() == 64);

/// `struct io_uring_getevents_arg`
#[repr(C)]
#[derive(Default)]
pub struct GeteventsArg<'a> {
    pub sigmask: Option<&'a u64>,
    /// 8 with a mask, or the kernel refuses it
    pub sigmask_sz: u32,
    pub pad: u32,
    pub ts: Option<&'a Timespec>,
}

/// io_uring_setup(entries, params): the ring's descriptor, its sizes and
/// offsets in `params`
#[inline(always)]
pub fn sys_io_uring_setup(entries: u32, params: &mut IoUringParams) -> i64 {
    // SAFETY: a live reference to what the kernel reads and writes
    unsafe { syscall!(SYS_IO_URING_SETUP, entries, params) }
}

/// Submit `to_submit` entries of the ring and, with IORING_ENTER_GETEVENTS,
/// wait for `min_complete` completions; `arg` goes with IORING_ENTER_EXT_ARG
///
/// # Safety
/// The entries were stored by the ring's users from [`IoUringSqe`] values.
#[inline(always)]
pub unsafe fn sys_io_uring_enter(
    fd: u32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
    arg: Option<&GeteventsArg<'_>>,
) -> i64 {
    assert!(arg.is_some() == (flags & IORING_ENTER_EXT_ARG != 0));
    let size = arg.map_or(0, size_of_val);
    // SAFETY: a live argument; the memory the entries name is
    // `IoUringSqe::mem`'s contract
    unsafe {
        syscall!(
            SYS_IO_URING_ENTER,
            fd,
            to_submit,
            min_complete,
            flags,
            arg,
            size
        )
    }
}

/// A buffer to register, as numbers: registering pins the pages it finds
/// there, and only requests ([`IoUringSqe::mem`]) use them. All 0 is an empty
/// slot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RegBuf {
    pub base: u64,
    pub len: usize,
}

#[inline(always)]
pub fn sys_io_uring_register_buffers(fd: u32, bufs: &[RegBuf]) -> i64 {
    let (op, n) = (IORING_REGISTER_BUFFERS, bufs.len());
    // SAFETY: a live list
    unsafe { syscall!(SYS_IO_URING_REGISTER, fd, op, bufs.as_ptr(), n) }
}

#[inline(always)]
pub fn sys_io_uring_unregister_buffers(fd: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_IO_URING_REGISTER, fd, IORING_UNREGISTER_BUFFERS) }
}

#[inline(always)]
pub fn sys_io_uring_register_files(fd: u32, fds: &[i32]) -> i64 {
    let (op, n) = (IORING_REGISTER_FILES, fds.len());
    // SAFETY: a live list
    unsafe { syscall!(SYS_IO_URING_REGISTER, fd, op, fds.as_ptr(), n) }
}

/// Replace the registered files from slot `offset` on
#[inline(always)]
pub fn sys_io_uring_update_files(fd: u32, offset: u32, fds: &[i32]) -> i64 {
    /// `struct io_uring_files_update`
    #[repr(C)]
    struct Update {
        offset: u32,
        resv: u32,
        fds: *const i32,
    }
    let up = Update {
        offset,
        resv: 0,
        fds: fds.as_ptr(),
    };
    let op = IORING_REGISTER_FILES_UPDATE;
    // SAFETY: a live structure, and the live list it names
    unsafe { syscall!(SYS_IO_URING_REGISTER, fd, op, &up, fds.len()) }
}
