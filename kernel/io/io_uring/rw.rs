//! `IORING_OP_READ`, `WRITE`, `READV`, `WRITEV`, `READ_FIXED`, and `WRITE_FIXED`
//! (Linux `io_uring/rw.c`), as [`IoReq`]s dispatched through the static
//! [`super::opdef::OP_DEFS`] table.
//!
//! - `O_DIRECT` I/O on an async-DIO-capable file (`async_io::can_async_dio`) pins
//!   user pages (or slices a registered buffer) and issues asynchronously via
//!   `FileOps::dio_submit` on `Arc<IoReq>` (implementing `AsyncIo`).
//! - Buffered / stream / zero-length I/O tries a nonblocking `RwFlags::NOWAIT`
//!   pass inline and returns `IssueResult::NeedAsync(req)` to punt to `io-wq`
//!   on `WouldBlock` / `OperationNotSupported` (or immediately if `IOSQE_ASYNC`).
//! - IOPOLL reaping (`poll_add`, `poll_once`, `iopoll_check`; Linux
//!   `io_do_iopoll`) polls registered files for completed direct-I/O requests.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::abi::{IOSQE_ASYNC, IoUringSqe};
use super::ops::cqe_count;
use super::req::{IoReq, IssueFlags, IssueResult, OpData, done};
use super::rsrc::RegBuf;
use super::{IoRing, Submit};
use crate::fs::FileRef;
use crate::fs::file::{File, RwFlags};
use crate::fs::iov::IoVec;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::async_io;
use crate::mm::vma::gup::{PageSeg, PinnedPages, PinnedSlice};
use crate::task::current::current;
use crate::task::task_work::task_work_run;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kmem::KVec;
use crate::util::smallvec::SmallVec;

/// How a read or write names its memory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `len` bytes at `addr` (`READ`, `WRITE`)
    Buf,
    /// `len` iovecs at `addr` (`READV`, `WRITEV`)
    Vec,
    /// `len` bytes at `addr` of registered buffer `buf_index`
    /// (`READ_FIXED`, `WRITE_FIXED`)
    Fixed,
}

/// Memory backing an [`IoReq`]'s read or write payload.
pub enum RwMem {
    /// Imported user iovecs (`READ`, `WRITE`, `READV`, `WRITEV`)
    User(Vec<IoVec>),
    /// Registered buffer held across the request (`READ_FIXED`, `WRITE_FIXED`)
    Fixed(Arc<RegBuf>),
    /// User pages pinned for async `O_DIRECT`
    DioPinned(PinnedPages),
    /// Slices of a registered buffer pinned for async `O_DIRECT`
    DioFixed {
        _held: Arc<RegBuf>,
        segs: SmallVec<PageSeg, 4>,
    },
}

/// Prepared read/write payload inside [`OpData::Rw`].
pub struct RwData {
    pub write: bool,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub flags: RwFlags,
    pub rwf_nowait: bool,
    /// Resolved byte offset for async `O_DIRECT`
    pub pos: u64,
    /// True if `off == u64::MAX` (`REQ_F_CUR_POS`)
    pub cur_pos: bool,
    pub mem: RwMem,
    /// Current `dio_submit` attempt is the nonblocking pass
    pub nowait_issue: AtomicBool,
    /// Nonblocking `dio_submit` ended with `EAGAIN`; reissue blocking in `io-wq`
    pub reissue: AtomicBool,
}

impl RwData {
    /// Total byte length requested by this read/write (for link-chain short I/O).
    pub fn want_len(&self) -> usize {
        match &self.mem {
            RwMem::User(v) => crate::fs::io::seg_len(v),
            RwMem::Fixed(_) => self.len as usize,
            RwMem::DioPinned(p) => p.len(),
            RwMem::DioFixed { segs, .. } => segs.iter().map(|s| s.len as usize).sum(),
        }
    }
}

/// Shared prep for all 6 read/write opcodes.
fn prep_rw_common(
    ring: &Arc<IoRing>,
    s: &Submit,
    sqe: &IoUringSqe,
    file: Option<&FileRef>,
    write: bool,
    kind: Kind,
) -> KernelResult<OpData> {
    let file = file.ok_or(KernelError::BadFd)?;
    async_io::check_file_mode(file, write)?;
    let raw_flags = crate::fs::iov::rwf_check(sqe.op_flags as i32)?;
    let flags = async_io::check_iopoll_flags(file, raw_flags, ring.iopoll)?;
    if sqe.off != u64::MAX && sqe.off > i64::MAX as u64 {
        return Err(KernelError::InvalidArgument);
    }
    let select = sqe.flags & super::abi::IOSQE_BUFFER_SELECT != 0;
    let mem = match kind {
        Kind::Fixed => {
            let b = s.fixed_buf(sqe.buf_index)?;
            // Validate range at prep time (Linux `io_import_reg_buf`)
            b.slice(sqe.addr, sqe.len as usize)?;
            RwMem::Fixed(b.clone())
        }
        Kind::Vec if select => {
            // Linux io_iov_buffer_select_prep: len == 1 and readable iovec
            if sqe.len != 1 {
                return Err(KernelError::InvalidArgument);
            }
            let _ = crate::uaccess::UserPtr::<crate::fs::iov::IoVec>::new(sqe.addr).read()?;
            RwMem::User(Vec::new())
        }
        Kind::Buf if select => RwMem::User(Vec::new()),
        Kind::Vec => RwMem::User(async_io::import(sqe.addr, u64::from(sqe.len), true)?),
        Kind::Buf => RwMem::User(async_io::import(sqe.addr, u64::from(sqe.len), false)?),
    };
    Ok(OpData::Rw(RwData {
        write,
        off: sqe.off,
        addr: sqe.addr,
        len: sqe.len,
        rwf_nowait: flags.nowait(),
        flags,
        pos: 0,
        cur_pos: sqe.off == u64::MAX,
        mem,
        nowait_issue: AtomicBool::new(false),
        reissue: AtomicBool::new(false),
    }))
}

pub fn prep_read(
    ring: &Arc<IoRing>,
    s: &Submit,
    sqe: &IoUringSqe,
    file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_rw_common(ring, s, sqe, file, false, Kind::Buf)
}

pub fn prep_write(
    ring: &Arc<IoRing>,
    s: &Submit,
    sqe: &IoUringSqe,
    file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_rw_common(ring, s, sqe, file, true, Kind::Buf)
}

pub fn prep_readv(
    ring: &Arc<IoRing>,
    s: &Submit,
    sqe: &IoUringSqe,
    file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_rw_common(ring, s, sqe, file, false, Kind::Vec)
}

pub fn prep_writev(
    ring: &Arc<IoRing>,
    s: &Submit,
    sqe: &IoUringSqe,
    file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_rw_common(ring, s, sqe, file, true, Kind::Vec)
}

pub fn prep_read_fixed(
    ring: &Arc<IoRing>,
    s: &Submit,
    sqe: &IoUringSqe,
    file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_rw_common(ring, s, sqe, file, false, Kind::Fixed)
}

pub fn prep_write_fixed(
    ring: &Arc<IoRing>,
    s: &Submit,
    sqe: &IoUringSqe,
    file: Option<&FileRef>,
) -> KernelResult<OpData> {
    prep_rw_common(ring, s, sqe, file, true, Kind::Fixed)
}

/// Issue any prepared read/write [`IoReq`].
pub fn issue_rw(
    req: Arc<IoReq>,
    issue_flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    let Some(file) = req.file.clone() else {
        return done(Err(KernelError::BadFd));
    };
    if req.sqe_flags & super::abi::IOSQE_BUFFER_SELECT != 0 {
        return done(Err(KernelError::NoBufferSpace));
    }

    // Direct non-chain inline submission on an async-DIO file uses `dio_submit`
    // directly via `Arc<IoReq>: AsyncIo`.
    let try_dio = issue_flags.contains(IssueFlags::NONBLOCK)
        && !issue_flags.contains(IssueFlags::CHAIN)
        && async_io::can_async_dio(&file)
        && matches!(&req.data, OpData::Rw(rw) if rw.want_len() > 0);
    if try_dio {
        return issue_async_dio(req, &file);
    }

    let (write, rw_flags, rwf_nowait) = match &req.data {
        OpData::Rw(rw) => (rw.write, rw.flags, rw.rwf_nowait),
        _ => return done(Err(KernelError::InvalidArgument)),
    };

    if issue_flags.contains(IssueFlags::NONBLOCK) {
        if req.sqe_flags & IOSQE_ASYNC != 0 {
            return IssueResult::NeedAsync(req);
        }
        let OpData::Rw(rw) = &req.data else {
            return done(Err(KernelError::InvalidArgument));
        };
        match run_blocking(&file, rw, write, rw_flags | RwFlags::NOWAIT) {
            Err(KernelError::WouldBlock | KernelError::OperationNotSupported) if !rwf_nowait => {
                return IssueResult::NeedAsync(req);
            }
            res => return done(res),
        }
    }

    let OpData::Rw(rw) = &req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    done(run_blocking(&file, rw, write, rw_flags))
}

/// Submit asynchronous `O_DIRECT` I/O on the already-allocated `Arc<IoReq>`.
fn issue_async_dio(mut req: Arc<IoReq>, file: &FileRef) -> IssueResult {
    if req.ring.iopoll
        && let Err(e) = req.ring.poll_add(file)
    {
        return done(Err(e));
    }

    let (force_async, rwf_nowait) = {
        let Some(r) = Arc::get_mut(&mut req) else {
            return done(Err(KernelError::InvalidArgument));
        };
        // Prepare pinned pages / fixed buffer segments and resolve offset.
        let OpData::Rw(rw) = &mut r.data else {
            return done(Err(KernelError::InvalidArgument));
        };
        let (pos, cur_pos) = match rw.off {
            u64::MAX => (file.get_pos(), true),
            o if o > i64::MAX as u64 => return done(Err(KernelError::InvalidArgument)),
            o => (o, false),
        };
        let len = rw.want_len();
        if let Err(e) = crate::fs::io::verify_area(file, Some(pos), len) {
            return done(Err(e));
        }
        let dio_mem = match &rw.mem {
            RwMem::User(segs) => match async_io::pin(segs, rw.write) {
                Ok(pp) => RwMem::DioPinned(pp),
                Err(e) => return done(Err(e)),
            },
            RwMem::Fixed(b) => match b.slice(rw.addr, rw.len as usize) {
                Ok(slice) => RwMem::DioFixed {
                    segs: slice.into_segs(),
                    _held: b.clone(),
                },
                Err(e) => return done(Err(e)),
            },
            _ => return done(Err(KernelError::InvalidArgument)),
        };
        rw.mem = dio_mem;
        rw.pos = pos;
        rw.cur_pos = cur_pos;
        rw.flags = file.resolve_rw_flags(rw.flags);
        let rwf_nowait = rw.rwf_nowait;

        let tctx = match r.prepare_dio() {
            Ok(t) => t,
            Err(e) => return done(Err(e)),
        };
        if r.ring.iopoll
            && let Err(e) = tctx.note_ring(&r.ring)
        {
            return done(Err(e));
        }
        r.count();
        (r.sqe_flags & IOSQE_ASYNC != 0, rwf_nowait)
    };

    if force_async {
        return match req.dio_reissue() {
            Ok(()) => IssueResult::Queued,
            Err((_, e)) => done(Err(e)),
        };
    }

    match req.dio_issue(true) {
        Ok(None) => IssueResult::Queued,
        Ok(Some(n)) => {
            if let OpData::Rw(rw) = &req.data
                && rw.cur_pos
            {
                file.set_pos(rw.pos + n as u64);
            }
            done(Ok(cqe_count(n)))
        }
        Err(KernelError::WouldBlock | KernelError::OperationNotSupported) if !rwf_nowait => {
            match req.dio_reissue() {
                Ok(()) => IssueResult::Queued,
                Err((_, e)) => done(Err(e)),
            }
        }
        Err(e) => done(Err(e)),
    }
}

/// Read or write `rw` at its offset to completion (or nonblocking with
/// `RwFlags::NOWAIT` in `flags`).
fn run_blocking(file: &File, rw: &RwData, write: bool, flags: RwFlags) -> KernelResult<i32> {
    match &rw.mem {
        RwMem::User(segs) => rw_one(file, segs, rw.off, write, flags),
        RwMem::Fixed(b) => {
            let slice = b.slice(rw.addr, rw.len as usize)?;
            rw_pinned(file, &slice, rw.off, write, flags)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Read or write pinned pages at `offset` (`u64::MAX`: file position).
fn rw_pinned(
    file: &File,
    p: &PinnedSlice<'_>,
    offset: u64,
    write: bool,
    flags: RwFlags,
) -> KernelResult<i32> {
    let at = (offset != u64::MAX).then_some(offset);
    if at.is_some_and(|o| o > i64::MAX as u64) {
        return Err(KernelError::InvalidArgument);
    }
    let len: usize = p.segs().iter().map(|s| s.len as usize).sum();
    let _pos = at.is_none().then(|| file.pos_lock());
    crate::fs::io::verify_area(file, at, len)?;
    let flags = file.resolve_rw_flags(flags);
    let r = if write {
        file.write_iter(&mut IovSource::pinned(p), at, flags)
    } else {
        file.read_iter(&mut IovDest::pinned(p), at, flags)
    };
    r.map(cqe_count)
}

/// Read or write `segs` at `offset` (`u64::MAX`: file position).
fn rw_one(
    file: &File,
    segs: &[IoVec],
    offset: u64,
    write: bool,
    flags: RwFlags,
) -> KernelResult<i32> {
    let at = (offset != u64::MAX).then_some(offset);
    if at.is_some_and(|o| o > i64::MAX as u64) {
        return Err(KernelError::InvalidArgument);
    }
    let _pos = at.is_none().then(|| file.pos_lock());
    crate::fs::io::verify_area(file, at, crate::fs::io::seg_len(segs))?;
    let flags = file.resolve_rw_flags(flags);
    let r = if write {
        crate::fs::io::file_writev(file, segs, at, flags)
    } else {
        crate::fs::io::file_readv(file, segs, at, flags)
    };
    r.map(cqe_count)
}

impl IoRing {
    /// Note `f` as having polled requests in flight
    fn poll_add(&self, f: &FileRef) -> KernelResult<()> {
        let mut l = self.poll_files.lock();
        if !l.iter().any(|x| FileRef::ptr_eq(x, f)) {
            l.try_push(f.clone())?;
        }
        Ok(())
    }

    /// Reap the polled requests once; with none in flight the list
    /// empties
    pub(super) fn poll_once(&self) {
        let mut l = self.poll_files.lock();
        if self.inflight.load(Ordering::Acquire) == 0 {
            // Released after the lock: a last file reference may sleep
            let old = core::mem::replace(&mut *l, KVec::new());
            drop(l);
            drop(old);
            return;
        }
        for f in l.iter() {
            f.f_op.iopoll(f);
        }
    }

    /// GETEVENTS on an IOPOLL ring (Linux io_iopoll_check): poll for
    /// `min` CQEs; it returns early with nothing in flight, on a signal
    /// (EINTR) or when the task should give up the CPU (0, as Linux on
    /// need_resched)
    pub(super) fn iopoll_check(&self, min: u32, consume_drop: bool) -> KernelResult<()> {
        let min = min.min(self.rings.cq_entries());
        task_work_run();
        self.flush_overflow();
        if self.take_dropped(consume_drop) {
            return Err(KernelError::BadRequest);
        }
        if self.cq_events() != 0 {
            return Ok(());
        }
        let me = current();
        loop {
            task_work_run();
            if self.cq_events() >= min || self.inflight.load(Ordering::Acquire) == 0 {
                return Ok(());
            }
            self.poll_once();
            task_work_run();
            if self.cq_events() >= min {
                return Ok(());
            }
            if me.sigpending() {
                return Err(KernelError::Interrupted);
            }
            if me.has_tif(crate::task::tif::NEED_RESCHED) {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_dsync_reaches_the_request() {
        let f = RwFlags::resolve(RwFlags::DIRECT | RwFlags::DSYNC, RwFlags::empty());
        assert!(f.contains(RwFlags::DSYNC) && f.contains(RwFlags::DIRECT));
        let f = RwFlags::resolve(RwFlags::DIRECT | RwFlags::SYNC, RwFlags::NOWAIT);
        assert!(f.contains(RwFlags::SYNC) && f.contains(RwFlags::NOWAIT));
    }

    #[test]
    fn rwf_append_over_o_append() {
        let f = RwFlags::resolve(RwFlags::DIRECT, RwFlags::APPEND);
        assert!(f.contains(RwFlags::APPEND));
        let f = RwFlags::resolve(RwFlags::APPEND, RwFlags::NOAPPEND);
        assert!(!f.contains(RwFlags::APPEND) && !f.contains(RwFlags::NOAPPEND));
        let f = RwFlags::resolve(RwFlags::APPEND, RwFlags::empty());
        assert!(f.contains(RwFlags::APPEND));
    }
}
