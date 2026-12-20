//! io_uring's operations other than reads and writes, through their
//! syscalls (Linux io_uring/{openclose,sync,statx,truncate,net,poll,
//! timeout,cancel}.c): how each is issued (`how`), inline, after a
//! nonblocking attempt, or always in an io-wq worker as Linux does, and
//! the poll/timeout/cancel bookkeeping that runs inline (it never
//! completes asynchronously: BUGS "io_uring gaps")

use super::abi::*;
use super::opreq::OpenArgs;
use super::{IoRing, Submit};
use crate::uaccess::{UserPtr, copy_val_from_user};
use crate::util::error::{KernelError, KernelResult};

/// A byte count as a CQE result: cqe.res is 32 bits, and a larger count
/// truncates as Linux's (an int `ret`)
pub fn cqe_count(n: usize) -> i32 {
    n as i32
}

/// recv/send: do not wait (MSG_DONTWAIT)
const MSG_DONTWAIT: u32 = 0x40;

/// How an operation is issued
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// In io_uring_enter, to its end: it never blocks, or it is the
    /// ring's own bookkeeping (needs the submission state)
    Inline,
    /// A nonblocking attempt first (MSG_DONTWAIT); EAGAIN goes to a
    /// worker (Linux: -EAGAIN of an IO_URING_F_NONBLOCK issue)
    TryNoWait,
    /// Always a worker (Linux: no nonblocking path, the issue returns
    /// -EAGAIN under IO_URING_F_NONBLOCK: fsync, statx, openat, ...)
    Punt,
}

/// How the non-read/write opcode `op` is issued
pub fn how(op: u8) -> How {
    match op {
        IORING_OP_OPENAT | IORING_OP_OPENAT2 | IORING_OP_FSYNC | IORING_OP_STATX
        | IORING_OP_FTRUNCATE | IORING_OP_ACCEPT | IORING_OP_CONNECT => How::Punt,
        IORING_OP_SEND | IORING_OP_RECV | IORING_OP_SENDMSG | IORING_OP_RECVMSG => How::TryNoWait,
        _ => How::Inline,
    }
}

/// The operation may block for good (a socket): an unbounded worker
pub fn unbound(op: u8) -> bool {
    matches!(
        op,
        IORING_OP_ACCEPT
            | IORING_OP_CONNECT
            | IORING_OP_SEND
            | IORING_OP_RECV
            | IORING_OP_SENDMSG
            | IORING_OP_RECVMSG
    )
}

/// Run an inline operation of `sqe`; None for an opcode that is not
/// one of them
pub fn issue(r: &IoRing, s: &mut Submit, sqe: &IoUringSqe) -> Option<KernelResult<i32>> {
    Some(match sqe.opcode {
        IORING_OP_NOP => Ok(0),
        IORING_OP_CLOSE => {
            crate::fs::open::close_deferred(crate::task::Fd::from_raw(sqe.fd)).map(|()| 0)
        }
        IORING_OP_POLL_ADD => poll_add(r, s, sqe),
        IORING_OP_POLL_REMOVE | IORING_OP_TIMEOUT_REMOVE => remove(r, s, sqe),
        IORING_OP_TIMEOUT => timeout(r, s, sqe),
        IORING_OP_ASYNC_CANCEL => cancel(r, s, sqe),
        IORING_OP_SHUTDOWN => net(sqe, 0)?,
        _ => return None,
    })
}

/// The nonblocking attempt of a TryNoWait operation
pub fn try_nowait(sqe: &IoUringSqe) -> KernelResult<i32> {
    net(sqe, MSG_DONTWAIT).unwrap_or(Err(KernelError::InvalidArgument))
}

/// Run `sqe` to its end, blocking (an io-wq worker): a Punt or
/// TryNoWait operation, or an inline one (in a chain)
pub fn run_blocking(sqe: &IoUringSqe) -> KernelResult<i32> {
    match sqe.opcode {
        IORING_OP_NOP => Ok(0),
        IORING_OP_CLOSE => {
            crate::fs::syscall::sys_close(crate::task::Fd::from_raw(sqe.fd)).map(|()| 0)
        }
        IORING_OP_FSYNC => fsync(sqe),
        IORING_OP_STATX => crate::fs::syscall::sys_statx(
            sqe.fd,
            UserPtr::new(sqe.addr),
            sqe.op_flags as i32,
            sqe.len,
            UserPtr::new(sqe.off),
        )
        .map(|()| 0),
        IORING_OP_FTRUNCATE => {
            crate::fs::syscall::sys_ftruncate(crate::task::Fd::from_raw(sqe.fd), sqe.off as i64)
                .map(|()| 0)
        }
        // Valid inside a chain; it arms nothing (BUGS "io_uring gaps")
        IORING_OP_LINK_TIMEOUT => Ok(0),
        _ => net(sqe, 0).unwrap_or(Err(KernelError::InvalidArgument)),
    }
}

/// The opcode's prep at submission (Linux def->prep from io_init_req):
/// what must be copied from user memory now, so the SQE's pointers are
/// not read again (IORING_FEAT_SUBMIT_STABLE); an error ends the batch
pub fn prep(sqe: &IoUringSqe) -> KernelResult<Option<OpenArgs>> {
    match sqe.opcode {
        IORING_OP_OPENAT | IORING_OP_OPENAT2 => open_prep(sqe).map(Some),
        _ => Ok(None),
    }
}

/// Linux io_openat_prep / io_openat2_prep, then __io_openat_prep: the
/// open_how (OPENAT: from open_flags and the mode in len; OPENAT2:
/// copied from addr2, len bytes, EINVAL below the first version, E2BIG,
/// EFAULT), no buffer index (EINVAL), no registered file (EBADF),
/// O_LARGEFILE unless O_PATH, the name copied in (getname: an empty one
/// ENOENT), a direct slot (file_index) not with O_CLOEXEC (EINVAL), and
/// RLIMIT_NOFILE as of now
fn open_prep(sqe: &IoUringSqe) -> KernelResult<OpenArgs> {
    use crate::fs::open::build_open_how;
    let mut how = if sqe.opcode == IORING_OP_OPENAT2 {
        crate::fs::open::copy_open_how(sqe.off, sqe.len as usize)?
    } else {
        build_open_how(sqe.op_flags, sqe.len)
    };
    if sqe.buf_index != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.flags & IOSQE_FIXED_FILE != 0 {
        return Err(KernelError::BadFd);
    }
    crate::fs::open::force_largefile(&mut how);
    let name = crate::fs::namei::getname(UserPtr::new(sqe.addr), false)?;
    let slot = sqe.splice_fd_in as u32;
    if slot != 0 && how.flags & u64::from(crate::fs::file::flags::O_CLOEXEC) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(OpenArgs {
        dfd: sqe.fd,
        name,
        how,
        slot,
        nofile: crate::fs::syscall::get_nofile_limit(),
    })
}

/// Linux io_openat2: the open flags built (EINVAL), then a descriptor
/// reserved below the prep's RLIMIT_NOFILE and the file installed there,
/// or with a slot the file installed in the registered table under the
/// submission lock: `held` if the caller has it (Linux
/// io_ring_submit_lock skips it then), else taken
pub fn open(r: &IoRing, a: &OpenArgs, held: Option<&mut Submit>) -> KernelResult<i32> {
    use crate::fs::open::{open_file, open_install};
    if a.slot == 0 {
        return open_install(a.dfd, &a.name, &a.how, a.nofile).map(crate::task::Fd::raw);
    }
    let file = open_file(a.dfd, &a.name, &a.how)?;
    match held {
        Some(s) => {
            let (res, old) = s.fixed_install(file, a.slot);
            // A replaced file's put is deferred (fput); fine under it
            drop(old);
            res
        }
        None => r.fixed_install(file, a.slot),
    }
}

/// Linux io_fsync_prep, io_fsync: bytes [off, off + len] synced (to
/// the end for an end past LLONG_MAX or a zero len at 0), data only
/// with IORING_FSYNC_DATASYNC
fn fsync(sqe: &IoUringSqe) -> KernelResult<i32> {
    use crate::fs::pageio::sync::{LLONG_MAX, vfs_fsync_range};
    if sqe.addr != 0
        || sqe.buf_index != 0
        || sqe.splice_fd_in != 0
        || sqe.op_flags & !IORING_FSYNC_DATASYNC != 0
        || (sqe.off as i64) < 0
    {
        return Err(KernelError::InvalidArgument);
    }
    let file = crate::fs::io::fget(crate::task::Fd::from_raw(sqe.fd))?;
    // loff_t end = off + len; end > 0 ? end : LLONG_MAX
    let end = match (sqe.off as i64).checked_add(i64::from(sqe.len)) {
        Some(e) if e > 0 => e as u64,
        _ => LLONG_MAX,
    };
    let datasync = sqe.op_flags & IORING_FSYNC_DATASYNC != 0;
    vfs_fsync_range(&file, sqe.off, end, datasync).map(|()| 0)
}

/// The socket operations, through their syscalls, `more` (MSG_*) added
/// to the SQE's flags of a send or receive
fn net(sqe: &IoUringSqe, more: u32) -> Option<KernelResult<i32>> {
    use crate::net::syscall as n;
    let (fd, addr) = (sqe.fd, UserPtr::new(sqe.addr));
    let flags = sqe.op_flags as i32;
    let mflags = (sqe.op_flags | more) as i32;
    let len = u64::from(sqe.len);
    Some(match sqe.opcode {
        IORING_OP_ACCEPT if flags != 0 => n::sys_accept4(fd, addr, UserPtr::new(sqe.off), flags),
        IORING_OP_ACCEPT => n::sys_accept(fd, addr, UserPtr::new(sqe.off)),
        IORING_OP_CONNECT => n::sys_connect(fd, addr, sqe.off).map(|()| 0),
        IORING_OP_SEND => n::sys_sendto(fd, addr, len, mflags, UserPtr::new(0), 0).map(cqe_count),
        IORING_OP_RECV => {
            n::sys_recvfrom(fd, addr, len, mflags, UserPtr::new(0), UserPtr::new(0)).map(cqe_count)
        }
        IORING_OP_SENDMSG => n::sys_sendmsg(fd, UserPtr::new(sqe.addr), mflags).map(cqe_count),
        IORING_OP_RECVMSG => n::sys_recvmsg(fd, UserPtr::new(sqe.addr), mflags).map(cqe_count),
        IORING_OP_SHUTDOWN => n::sys_shutdown(fd, sqe.len as i32).map(|()| 0),
        _ => return None,
    })
}

/// IORING_OP_POLL_ADD: the events if the file is ready, else noted as
/// pending (it never completes later: BUGS "io_uring gaps")
fn poll_add(r: &IoRing, s: &mut Submit, sqe: &IoUringSqe) -> KernelResult<i32> {
    let file = r.sqe_file(s, sqe)?;
    let ready = file.f_op.poll(&file, None);
    let wanted = (sqe.op_flags & 0xFFFF) as u16;
    if ready & wanted != 0 {
        return Ok(i32::from(ready));
    }
    s.note_pending(sqe.user_data, r.cq_entries())?;
    Ok(0)
}

/// IORING_OP_POLL_REMOVE / TIMEOUT_REMOVE: cancel the pending operation
/// whose user_data is `addr`, posting its ECANCELED
fn remove(r: &IoRing, s: &mut Submit, sqe: &IoUringSqe) -> KernelResult<i32> {
    let target = sqe.addr;
    let i = s
        .pending
        .iter()
        .position(|&u| u == target)
        .ok_or(KernelError::NotFound)?;
    s.pending.remove(i);
    r.post_cqe(target, KernelError::Canceled.to_errno_neg(), 0);
    Ok(0)
}

/// IORING_OP_TIMEOUT: noted as pending (no timer arms it: BUGS
/// "io_uring gaps"); an expired pure timeout is ETIME
fn timeout(r: &IoRing, s: &mut Submit, sqe: &IoUringSqe) -> KernelResult<i32> {
    if sqe.addr == 0 {
        return Err(KernelError::InvalidArgument);
    }
    // struct __kernel_timespec { i64 tv_sec; i64 tv_nsec; }
    let [sec, nsec] = copy_val_from_user::<[i64; 2]>(sqe.addr)?;
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(KernelError::InvalidArgument);
    }
    let ns = (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64);
    // CLOCK_MONOTONIC unless IORING_TIMEOUT_REALTIME (Linux
    // io_timeout_get_clock); IORING_TIMEOUT_ABS is bit 0
    let now = if sqe.op_flags & IORING_TIMEOUT_REALTIME != 0 {
        crate::time::realtime_ns()
    } else {
        crate::time::monotonic_ns()
    };
    let deadline = if sqe.op_flags & 1 != 0 {
        ns
    } else {
        crate::time::deadline_after(now, ns)
    };
    if now >= deadline {
        return Err(KernelError::TimerExpired);
    }
    s.note_pending(sqe.user_data, r.cq_entries())?;
    Ok(0)
}

/// IORING_OP_ASYNC_CANCEL: cancel the first pending operation whose
/// user_data is `addr`, or every one with IORING_ASYNC_CANCEL_ALL
/// (bit 0), in one pass (Linux io_poll_cancel_all): the count cancelled,
/// which may be 0
fn cancel(r: &IoRing, s: &mut Submit, sqe: &IoUringSqe) -> KernelResult<i32> {
    let target = sqe.addr;
    let all = sqe.op_flags & 1 != 0;
    let mut n = 0;
    s.pending.retain(|&u| {
        if u != target || (n > 0 && !all) {
            return true;
        }
        r.post_cqe(target, KernelError::Canceled.to_errno_neg(), 0);
        n += 1;
        false
    });
    match n {
        _ if all => Ok(n),
        0 => Err(KernelError::NotFound),
        _ => Ok(0),
    }
}
