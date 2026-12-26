//! IOCB_CMD_PREAD/PWRITE/PREADV/PWRITEV and FSYNC/FDSYNC (Linux fs/aio.c
//! aio_read, aio_write, aio_prep_rw, aio_fsync)
//!
//! What can fail before the file's read or write is called fails the
//! io_submit (no event): the RWF_* flags, the priority, the file's mode,
//! the memory's import, the position. From then on every result is the
//! request's event: an O_DIRECT I/O on a file that starts it without
//! waiting (`FileOps::can_async_dio`: block devices, vfat) gets its
//! memory pinned and its event from the bios' end, any other read or
//! write runs to its end within io_submit (Linux: ->read_iter returns
//! rather than -EIOCBQUEUED), its event posted before io_submit
//! returns. FSYNC and FDSYNC run in a system workqueue worker with the
//! submitter's credentials (Linux aio_fsync: INIT_WORK + schedule_work).

use alloc::sync::Arc;

use super::abi::Iocb;
use super::kiocb::{Base, Kiocb, Op};
use crate::fs::file::{File, RwFlags};
use crate::fs::iov::IoVec;
use crate::io::kiocb as shared_kiocb;
use crate::task::workqueue::{SYSTEM_WQ, Work};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;

/// The request's I/O flags: the file's (O_DIRECT, O_DSYNC, O_APPEND,
/// ...) and the iocb's RWF_* ones, which are checked (EOPNOTSUPP for
/// unknown ones), RWF_APPEND / RWF_NOAPPEND over O_APPEND; polled I/O
/// is dropped, as nothing polls for it (Linux aio_prep_rw)
fn prep_flags(file: &File, iocb: &Iocb) -> KernelResult<RwFlags> {
    if iocb.aio_flags & super::abi::IOCB_FLAG_IOPRIO != 0 {
        crate::block::ioprio::ioprio_check_cap(iocb.aio_reqprio as u16)?;
    }
    let flags = shared_kiocb::prep_rw_flags(file, iocb.aio_rw_flags)?;
    Ok(flags - RwFlags::HIPRI)
}

/// IOCB_CMD_PREAD(V) (`write` false) or PWRITE(V) of `b`
pub fn aio_rw(b: Base, iocb: &Iocb, write: bool, vectored: bool) -> KernelResult<()> {
    let flags = prep_flags(&b.file, iocb)?;
    shared_kiocb::check_file_mode(&b.file, write)?;
    let segs = shared_kiocb::import(iocb.aio_buf, iocb.aio_nbytes, vectored)?;
    let len = crate::fs::io::seg_len(&segs);
    // Linux rw_verify_area: a negative position is EINVAL
    let pos = u64::try_from(iocb.aio_offset).map_err(|_| KernelError::InvalidArgument)?;
    crate::fs::io::verify_area(&b.file, Some(pos), len)?;
    if shared_kiocb::can_async_dio(&b.file) && len > 0 {
        return start_async(b, &segs, pos, write, flags);
    }
    let k = Kiocb::new(b, Op::Rw(None))?;
    let at = shared_kiocb::is_positioned_file(k.file()).then_some(pos);
    let r = if write {
        crate::fs::io::file_writev(k.file(), &segs, at, flags)
    } else {
        crate::fs::io::file_readv(k.file(), &segs, at, flags)
    };
    k.done(r);
    k.put_thread();
    Ok(())
}

/// Start an O_DIRECT read or write of `segs` at `pos` (Linux
/// __blkdev_direct_IO_async / do_blockdev_direct_IO for an async
/// kiocb): its event comes when the bios end, or now if it ended at
/// once or failed
fn start_async(b: Base, segs: &[IoVec], pos: u64, write: bool, flags: RwFlags) -> KernelResult<()> {
    let pins = shared_kiocb::pin(segs, write);
    let (pins, early) = match pins {
        Ok(p) => (Some(p), None),
        Err(e) => (None, Some(e)),
    };
    let k = Kiocb::new(b, Op::Rw(pins))?;
    if let Some(e) = early {
        k.done(Err(e));
        k.put_thread();
        return Ok(());
    }
    let io: Arc<dyn crate::block::dio::AsyncIo> = k.clone();
    match k.file().f_op.dio_submit(k.file(), io, pos, write, flags) {
        Ok(None) => {}
        Ok(Some(n)) => k.done(Ok(n)),
        Err(e) => k.done(Err(e)),
    }
    k.put_thread();
    Ok(())
}

/// IOCB_CMD_FSYNC (`datasync` false) or FDSYNC of `b` (Linux aio_fsync):
/// no buffer, offset, length or flags (EINVAL); run by a worker with the
/// submitter's credentials
pub fn aio_fsync(b: Base, iocb: &Iocb, datasync: bool) -> KernelResult<()> {
    if iocb.aio_buf != 0 || iocb.aio_offset != 0 || iocb.aio_nbytes != 0 || iocb.aio_rw_flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let creds = crate::task::current::current().cred_arc();
    let k = Kiocb::new(b, Op::Fsync)?;
    let mut job = Some((k.clone(), creds));
    let work = Work::try_new(move || {
        if let Some((k, creds)) = job.take() {
            let r = {
                let _c = crate::task::override_creds(creds);
                crate::fs::pageio::sync::vfs_fsync(k.file(), datasync)
            };
            k.done(r.map(|()| 0));
        }
    })
    .and_then(|w| try_arc(crate::sync::IrqSpinlock::new(w)));
    match work {
        Ok(w) => {
            SYSTEM_WQ.queue_work(w);
        }
        Err(_) => {
            // The work holds a reference: gone with it (Linux aio_fsync
            // returns EAGAIN on allocation failure)
            k.abandon();
            return Err(KernelError::WouldBlock);
        }
    }
    k.put_thread();
    Ok(())
}
