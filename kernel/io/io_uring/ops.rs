//! `io_uring` per-opcode `prep` and `issue` implementations for non-rw,
//! non-poll, non-timeout operations (`NOP`, `FSYNC`, `FTRUNCATE`, `OPENAT`,
//! `OPENAT2`, `CLOSE`, `STATX`, `ACCEPT`, `CONNECT`, `SEND`, `RECV`,
//! `SENDMSG`, `RECVMSG`, `SHUTDOWN`, `ASYNC_CANCEL`, `LINK_TIMEOUT`).
//!
//! Every file-taking opcode (`FSYNC`, `FTRUNCATE`, `ACCEPT`, `CONNECT`,
//! `SEND`, `RECV`, `SENDMSG`, `RECVMSG`, `SHUTDOWN`) operates directly on
//! `req.file` resolved uniformly in `IoReq::prep` (handling both normal fds
//! and `IOSQE_FIXED_FILE`).

use alloc::sync::Arc;

use super::abi::*;
use super::iowq::{Found, Target};
use super::req::{IoReq, IssueFlags, IssueResult, OpData, OpenArgs, done};
use super::tctx::tctx_get;
use super::{IoRing, Submit, poll, timeout};
use crate::fs::FileRef;
use crate::net::socket::{SOCK_CLOEXEC, SOCK_NONBLOCK};
use crate::net::syscall::KMsg;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

/// A byte count as a CQE result: `cqe.res` is 32 bits, truncating as Linux's
/// `int ret`.
pub fn cqe_count(n: usize) -> i32 {
    n as i32
}

/// `MSG_DONTWAIT` flag added during nonblocking socket issue attempts.
const MSG_DONTWAIT: u32 = 0x40;

// NOP & LINK_TIMEOUT

pub fn prep_nop(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    _sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    Ok(OpData::Nop)
}

pub fn issue_nop(_req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    IssueResult::Done(0)
}

pub fn prep_link_timeout(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    _sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    Ok(OpData::LinkTimeout)
}

pub fn issue_link_timeout(
    _req: IoReq,
    flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    if !flags.contains(IssueFlags::CHAIN) {
        return done(Err(KernelError::InvalidArgument));
    }
    // Valid inside a chain; arming link timeouts is still tracked in BUGS.md
    IssueResult::Done(0)
}

// FSYNC & FTRUNCATE (uniformly use `req.file`, supporting IOSQE_FIXED_FILE)

pub fn prep_fsync(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    use crate::fs::pageio::sync::LLONG_MAX;
    if sqe.addr != 0
        || sqe.buf_index != 0
        || sqe.splice_fd_in != 0
        || sqe.op_flags & !IORING_FSYNC_DATASYNC != 0
        || (sqe.off as i64) < 0
    {
        return Err(KernelError::InvalidArgument);
    }
    let end = match (sqe.off as i64).checked_add(i64::from(sqe.len)) {
        Some(e) if e > 0 => e as u64,
        _ => LLONG_MAX,
    };
    let datasync = sqe.op_flags & IORING_FSYNC_DATASYNC != 0;
    Ok(OpData::Fsync {
        off: sqe.off,
        end,
        datasync,
    })
}

pub fn issue_fsync(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::Fsync { off, end, datasync } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    done(crate::fs::pageio::sync::vfs_fsync_range(file, off, end, datasync).map(|()| 0))
}

pub fn prep_ftruncate(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.addr != 0
        || sqe.len != 0
        || sqe.buf_index != 0
        || sqe.splice_fd_in != 0
        || sqe.op_flags != 0
        || (sqe.off as i64) < 0
    {
        return Err(KernelError::InvalidArgument);
    }
    Ok(OpData::Ftruncate {
        length: sqe.off as i64,
    })
}

pub fn issue_ftruncate(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::Ftruncate { length } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    done(crate::fs::fd::ftruncate_file(file, length).map(|()| 0))
}

// OPENAT / OPENAT2 / CLOSE / STATX

fn prep_open_common(sqe: &IoUringSqe, is_openat2: bool) -> KernelResult<OpData> {
    use crate::fs::open::build_open_how;
    let mut how = if is_openat2 {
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
    Ok(OpData::Open(OpenArgs {
        dfd: sqe.fd,
        name,
        how,
        slot,
        nofile: crate::fs::syscall::get_nofile_limit(),
    }))
}

pub fn prep_openat(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_open_common(sqe, false)
}

pub fn prep_openat2(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_open_common(sqe, true)
}

pub fn issue_open(req: IoReq, _flags: IssueFlags, held: Option<&mut Submit>) -> IssueResult {
    use crate::fs::open::{open_file, open_install};
    let OpData::Open(a) = &req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    if a.slot == 0 {
        return done(open_install(a.dfd, &a.name, &a.how, a.nofile).map(crate::task::Fd::raw));
    }
    let file = match open_file(a.dfd, &a.name, &a.how) {
        Ok(f) => f,
        Err(e) => return done(Err(e)),
    };
    let res = match held {
        Some(s) => {
            let (res, old) = s.fixed_install(file, a.slot);
            drop(old);
            res
        }
        None => req.ring.fixed_install(file, a.slot),
    };
    done(res)
}

pub fn prep_close(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.off != 0 || sqe.addr != 0 || sqe.len != 0 || sqe.op_flags != 0 || sqe.buf_index != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.flags & IOSQE_FIXED_FILE != 0 {
        return Err(KernelError::BadFd);
    }
    let slot = sqe.splice_fd_in as u32;
    if slot != 0 && sqe.fd != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(OpData::Close { fd: sqe.fd, slot })
}

/// Close registered slot `idx` (Linux io_close_fixed): under the
/// submission lock the caller holds, or taking it
fn close_fixed(ring: &IoRing, held: Option<&mut Submit>, idx: usize) -> KernelResult<i32> {
    let old = match held {
        Some(s) => s.fixed_remove(idx),
        None => ring.submit.lock().fixed_remove(idx),
    };
    // The file goes after the lock
    old.map(|_| 0)
}

pub fn issue_close(req: IoReq, flags: IssueFlags, held: Option<&mut Submit>) -> IssueResult {
    let OpData::Close { fd, slot } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    if slot != 0 {
        return done(close_fixed(&req.ring, held, slot as usize - 1));
    }
    let res = if flags.contains(IssueFlags::WORKER) {
        crate::fs::syscall::sys_close(crate::task::Fd::from_raw(fd)).map(|()| 0)
    } else {
        crate::fs::open::close_deferred(crate::task::Fd::from_raw(fd)).map(|()| 0)
    };
    done(res)
}

pub fn prep_statx(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.buf_index != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.flags & IOSQE_FIXED_FILE != 0 {
        return Err(KernelError::BadFd);
    }
    let flags = sqe.op_flags as i32;
    let name = crate::fs::namei::getname_maybe_null(UserPtr::new(sqe.addr), flags)?;
    Ok(OpData::Statx {
        dfd: sqe.fd,
        name,
        flags,
        mask: sqe.len,
        statxbuf_addr: sqe.off,
    })
}

pub fn issue_statx(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::Statx {
        dfd,
        name,
        flags,
        mask,
        statxbuf_addr,
    } = &req.data
    else {
        return done(Err(KernelError::InvalidArgument));
    };
    let buf = UserPtr::new(*statxbuf_addr);
    done(crate::fs::stat::do_statx(*dfd, name, *flags, *mask, buf).map(|()| 0))
}

// Socket operations (uniformly use `req.file`, supporting IOSQE_FIXED_FILE)

pub fn prep_accept(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.len != 0 || sqe.buf_index != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // No multishot accept (IORING_ACCEPT_MULTISHOT), no accept into a
    // registered slot (file_index): BUGS.md, io_uring gaps
    if sqe.ioprio != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.op_flags as i32 & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(OpData::Accept {
        addr: sqe.addr,
        addrlen_ptr: sqe.off,
        flags: sqe.op_flags as i32,
    })
}

pub fn issue_accept(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::Accept {
        addr,
        addrlen_ptr,
        flags,
    } = req.data
    else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    done(crate::net::syscall::accept4_file(
        file,
        UserPtr::new(addr),
        UserPtr::new(addrlen_ptr),
        flags,
    ))
}

pub fn prep_connect(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.len != 0 || sqe.buf_index != 0 || sqe.op_flags != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let addr = crate::net::syscall::addr_arg(UserPtr::new(sqe.addr), sqe.off)?;
    Ok(OpData::Connect { addr })
}

pub fn issue_connect(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::Connect { addr } = &req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    done(crate::net::syscall::connect_file(file, addr).map(|()| 0))
}

/// The `ioprio` flags of a send or receive (Linux io_sendmsg_prep,
/// io_recvmsg_prep). IORING_RECVSEND_POLL_FIRST only orders the first
/// attempt after the readiness wait, which changes no result. A
/// multishot receive needs provided buffers; with IOSQE_BUFFER_SELECT
/// the request then fails for want of one (`IoReq::prep`).
fn sr_flags(sqe: &IoUringSqe, recv: bool) -> KernelResult<()> {
    let mut valid = IORING_RECVSEND_POLL_FIRST;
    if recv {
        valid |= IORING_RECV_MULTISHOT;
    }
    if sqe.ioprio & !valid != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let select = sqe.flags & IOSQE_BUFFER_SELECT != 0;
    if sqe.ioprio & IORING_RECV_MULTISHOT != 0 && !select {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

pub fn prep_send(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    // No destination address (addr2, addr_len): BUGS.md, io_uring gaps
    if sqe.off != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    sr_flags(sqe, false)?;
    Ok(OpData::Send {
        buf: sqe.addr,
        len: u64::from(sqe.len),
        flags: sqe.op_flags,
    })
}

pub fn issue_send(req: IoReq, issue_flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    if issue_flags.contains(IssueFlags::NONBLOCK) && req.sqe_flags & IOSQE_ASYNC != 0 {
        return IssueResult::NeedAsync(req);
    }
    let OpData::Send { buf, len, flags } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    let extra = if issue_flags.contains(IssueFlags::NONBLOCK) {
        MSG_DONTWAIT
    } else {
        0
    };
    let r = crate::net::syscall::sendto_file(
        file,
        UserPtr::new(buf),
        len,
        (flags | extra) as i32,
        UserPtr::new(0),
        0,
    )
    .map(cqe_count);
    if issue_flags.contains(IssueFlags::NONBLOCK) && r == Err(KernelError::WouldBlock) {
        return IssueResult::NeedAsync(req);
    }
    done(r)
}

pub fn prep_recv(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.off != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    sr_flags(sqe, true)?;
    Ok(OpData::Recv {
        buf: sqe.addr,
        len: u64::from(sqe.len),
        flags: sqe.op_flags,
    })
}

pub fn issue_recv(req: IoReq, issue_flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    if req.sqe_flags & super::abi::IOSQE_BUFFER_SELECT != 0 {
        let Some(file) = req.file.as_ref() else {
            return done(Err(KernelError::BadFd));
        };
        if crate::net::socket::sock_of(file).is_none() {
            return done(Err(KernelError::NotSocket));
        }
        return done(Err(KernelError::NoBufferSpace));
    }
    if issue_flags.contains(IssueFlags::NONBLOCK) && req.sqe_flags & IOSQE_ASYNC != 0 {
        return IssueResult::NeedAsync(req);
    }
    let OpData::Recv { buf, len, flags } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    let extra = if issue_flags.contains(IssueFlags::NONBLOCK) {
        MSG_DONTWAIT
    } else {
        0
    };
    let r = crate::net::syscall::recvfrom_file(
        file,
        UserPtr::new(buf),
        len,
        (flags | extra) as i32,
        UserPtr::new(0),
        UserPtr::new(0),
    )
    .map(cqe_count);
    if issue_flags.contains(IssueFlags::NONBLOCK) && r == Err(KernelError::WouldBlock) {
        return IssueResult::NeedAsync(req);
    }
    done(r)
}

pub fn prep_sendmsg(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.off != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    sr_flags(sqe, false)?;
    Ok(OpData::SendMsg {
        k: KMsg::send(UserPtr::new(sqe.addr))?,
        flags: sqe.op_flags,
    })
}

pub fn issue_sendmsg(
    req: IoReq,
    issue_flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    if issue_flags.contains(IssueFlags::NONBLOCK) && req.sqe_flags & IOSQE_ASYNC != 0 {
        return IssueResult::NeedAsync(req);
    }
    let OpData::SendMsg { k, flags } = &req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    let extra = if issue_flags.contains(IssueFlags::NONBLOCK) {
        MSG_DONTWAIT
    } else {
        0
    };
    let r =
        crate::net::syscall::sendmsg_file(file, k.clone(), (flags | extra) as i32).map(cqe_count);
    if issue_flags.contains(IssueFlags::NONBLOCK) && r == Err(KernelError::WouldBlock) {
        return IssueResult::NeedAsync(req);
    }
    done(r)
}

pub fn prep_recvmsg(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.off != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    sr_flags(sqe, true)?;
    let k = if sqe.flags & super::abi::IOSQE_BUFFER_SELECT != 0 {
        KMsg::recv_buf_select(UserPtr::new(sqe.addr))?
    } else {
        KMsg::recv(UserPtr::new(sqe.addr))?
    };
    Ok(OpData::RecvMsg {
        k,
        msg: sqe.addr,
        flags: sqe.op_flags,
    })
}

pub fn issue_recvmsg(
    req: IoReq,
    issue_flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    if req.sqe_flags & super::abi::IOSQE_BUFFER_SELECT != 0 {
        let Some(file) = req.file.as_ref() else {
            return done(Err(KernelError::BadFd));
        };
        if crate::net::socket::sock_of(file).is_none() {
            return done(Err(KernelError::NotSocket));
        }
        return done(Err(KernelError::NoBufferSpace));
    }
    if issue_flags.contains(IssueFlags::NONBLOCK) && req.sqe_flags & IOSQE_ASYNC != 0 {
        return IssueResult::NeedAsync(req);
    }
    let OpData::RecvMsg { k, msg, flags } = &req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    let extra = if issue_flags.contains(IssueFlags::NONBLOCK) {
        MSG_DONTWAIT
    } else {
        0
    };
    let umsg = UserPtr::new(*msg);
    let r = crate::net::syscall::recvmsg_file(file, k.clone(), umsg, (flags | extra) as i32)
        .map(cqe_count);
    if issue_flags.contains(IssueFlags::NONBLOCK) && r == Err(KernelError::WouldBlock) {
        return IssueResult::NeedAsync(req);
    }
    done(r)
}

pub fn prep_shutdown(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    Ok(OpData::Shutdown {
        how: sqe.len as i32,
    })
}

pub fn issue_shutdown(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::Shutdown { how } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.as_ref() else {
        return done(Err(KernelError::BadFd));
    };
    done(crate::net::syscall::shutdown_file(file, how).map(|()| 0))
}

// ASYNC_CANCEL (cancels real armed PollArms and TimeoutArms)

/// The cancel flags (Linux io_async_cancel_prep). Requests are matched
/// by user_data alone here: a match by file, opcode or any request is
/// refused (BUGS.md, io_uring gaps).
fn cancel_flags(sqe: &IoUringSqe) -> KernelResult<()> {
    const BY_KEY: u32 = IORING_ASYNC_CANCEL_ALL | IORING_ASYNC_CANCEL_USERDATA;
    const VALID: u32 = BY_KEY
        | IORING_ASYNC_CANCEL_FD
        | IORING_ASYNC_CANCEL_ANY
        | IORING_ASYNC_CANCEL_FD_FIXED
        | IORING_ASYNC_CANCEL_OP;
    let f = sqe.op_flags;
    let any = f & IORING_ASYNC_CANCEL_ANY != 0;
    if f & !VALID != 0
        || (any && f & (IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_OP) != 0)
        || (f & IORING_ASYNC_CANCEL_OP != 0 && sqe.len >= u32::from(IORING_OP_LAST))
        || f & !BY_KEY != 0
    {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

pub fn prep_async_cancel(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.off != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    cancel_flags(sqe)?;
    Ok(OpData::AsyncCancel {
        target_user_data: sqe.addr,
        all: sqe.op_flags & IORING_ASYNC_CANCEL_ALL != 0,
    })
}

pub fn issue_async_cancel(
    req: IoReq,
    _flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    let OpData::AsyncCancel {
        target_user_data,
        all,
    } = req.data
    else {
        return done(Err(KernelError::InvalidArgument));
    };
    // The submitter's io-wq first, then the armed polls, then the
    // timeouts (Linux io_try_cancel)
    let t = Target {
        ring: &req.ring,
        user_data: target_user_data,
    };
    let found = req
        .tctx()
        .cloned()
        .or_else(tctx_get)
        .map_or_else(Found::default, |c| c.cancel_work(t, all));
    if found.ended != 0 && !all {
        return IssueResult::Done(0);
    }
    let mut n = poll::cancel_polls(&req.ring, target_user_data, all);
    if all || n == 0 {
        n += timeout::cancel_timeouts(&req.ring, target_user_data, all);
    }
    if all {
        // Each request found counts, running ones too (Linux
        // __io_async_cancel)
        IssueResult::Done(n + (found.ended + found.running) as i32)
    } else if n != 0 {
        IssueResult::Done(0)
    } else if found.running != 0 {
        done(Err(KernelError::AlreadyInProgress))
    } else {
        done(Err(KernelError::NotFound))
    }
}
