//! Generic synchronous and asynchronous (`io_uring`) `O_DIRECT` engine for
//! block-backed filesystems (Linux `fs/direct-io.c` `__blockdev_direct_IO`).
//!
//! Filesystems (including loadable `.ko` filesystems such as `vfat.ko` and
//! `ext4.ko` via `ModuleFs`) plug their block-mapping and write-completion
//! hooks into [`DirectIoOps`] to share this lock-ordered direct I/O engine.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::block::dio::{self, AsyncIo, Extent};
use crate::fs::file::{File, RwFlags};
use crate::fs::inode::{Inode, InodeRef};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::pageio::buffer::BufferHead;
use crate::mm::PAGE_SIZE;
use crate::mm::cache::filemap;
use crate::mm::vma::gup::PageSeg;
use crate::sync::IrqSpinlock;
use crate::task::workqueue::{SYSTEM_WQ, Work};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

/// Filesystem-specific callbacks driving [`read`], [`write`], and [`submit`].
pub trait DirectIoOps {
    /// Map logical block `iblock` of `inode` into `bh`, allocating when `create` is true.
    fn get_block(
        &self,
        inode: &Inode,
        iblock: u64,
        bh: &BufferHead,
        create: bool,
    ) -> Result<(), KernelError>;

    /// Contiguous-allocation boundary (Linux `MSDOS_I(inode)->mmu_private`).
    /// Writes past this byte offset fall back to buffered I/O.
    fn mmu_private(&self, _inode: &Inode) -> u64 {
        u64::MAX
    }

    /// Reclaim blocks allocated beyond `i_size` after a failed direct write up to `to`.
    fn write_failed(&self, _inode: &Inode, _to: u64) {}

    /// Post-write hook invoked after `start..end` bytes have been written.
    fn post_write(
        &self,
        _inode: &Inode,
        _start: u64,
        _end: u64,
        _is_dio: bool,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    /// Buffered write fallback for holes, uninitialized gaps, or unpinnable ranges.
    fn buffered_write(
        &self,
        inode: &InodeRef,
        from: &mut IovSource<'_>,
        pos: u64,
    ) -> Result<usize, KernelError>;
}

fn last(pos: u64, count: usize) -> u64 {
    pos.saturating_add(count as u64 - 1)
}

fn blocksize(inode: &Inode, pos: u64, mem: u64) -> Result<u64, KernelError> {
    let sb = inode.superblock().ok_or(KernelError::Io)?;
    let bdev = sb.bdev().ok_or(KernelError::Io)?;
    let align = pos | mem;
    [sb.s_blocksize(), bdev.logical_block_size()]
        .into_iter()
        .map(u64::from)
        .find(|bs| align & (bs - 1) == 0)
        .ok_or(KernelError::InvalidArgument)
}

fn map_extents<O: DirectIoOps + ?Sized>(
    ops: &O,
    inode: &Inode,
    pos: u64,
    len: usize,
    write: bool,
) -> Result<Option<Vec<Extent>>, KernelError> {
    let bits = inode.blkbits();
    let bs = 1u64 << bits;
    let (end, size) = (pos + len as u64, inode.get_size());
    let map_bh = BufferHead::new_map(0);
    let mut out: Vec<Extent> = Vec::new();
    let mut at = pos;
    while at < end {
        let block = at >> bits;
        let off = at & (bs - 1);
        map_bh.clear_state();
        map_bh.set_size(((end - (block << bits)).div_ceil(bs) << bits) as usize);
        let create = write && (size == 0 || block > (size - 1) >> bits);
        ops.get_block(inode, block, &map_bh, create)?;
        let (disk, n) = if map_bh.mapped() {
            let n = (map_bh.size() as u64 - off).min(end - at) as usize;
            (Some((map_bh.blocknr() << bits) + off), n)
        } else if write {
            return Ok(None);
        } else {
            (None, (bs - off).min(end - at) as usize)
        };
        match (out.last_mut(), disk) {
            (Some((Some(o), l)), Some(d)) if *o + *l as u64 == d => *l += n,
            (Some((None, l)), None) => *l += n,
            _ => {
                out.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
                out.push((disk, n));
            }
        }
        at += n as u64;
    }
    Ok(Some(out))
}

/// Synchronous `O_DIRECT` read with buffered tail fallback.
pub fn read<O: DirectIoOps + ?Sized>(
    ops: &O,
    inode: &InodeRef,
    to: &mut IovDest<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    let count = to.len();
    if count == 0 {
        return Ok(0);
    }
    filemap::write_and_wait_range(inode, pos, last(pos, count))?;
    let n = direct_read(ops, inode, to, pos)?;
    if n == count || pos + n as u64 >= inode.get_size() {
        return Ok(n);
    }
    match filemap::read_iter(inode, to, pos + n as u64) {
        Ok(m) => Ok(n + m),
        Err(e) if n == 0 => Err(e),
        Err(_) => Ok(n),
    }
}

fn direct_read<O: DirectIoOps + ?Sized>(
    ops: &O,
    inode: &Inode,
    to: &mut IovDest<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    let count = to.len();
    let lock = inode.lock();
    let size = inode.get_size();
    if pos >= size {
        return Ok(0);
    }
    let sb = inode.superblock().ok_or(KernelError::Io)?;
    let bdev = sb.bdev().ok_or(KernelError::Io)?;
    let bs = blocksize(inode, pos, to.alignment())?;
    filemap::write_and_wait_range(inode, pos, last(pos, count))?;
    let len = (size.next_multiple_of(bs) - pos).min(count as u64) as usize;
    let m = match map_extents(ops, inode, pos, len, false) {
        Ok(Some(m)) => m,
        Ok(None) | Err(KernelError::OperationNotSupported) => return Ok(0),
        Err(e) => return Err(e),
    };
    to.truncate(len);
    let _dio = inode.dio_guard();
    let n = dio::direct_io_map(bdev, to, &m, lock)?;
    Ok(n.min((size - pos) as usize))
}

fn invalidate_pages(inode: &Inode, pos: u64, count: usize) -> Result<(), KernelError> {
    let end = last(pos, count);
    filemap::write_and_wait_range(inode, pos, end)?;
    let p = PAGE_SIZE;
    crate::mm::cache::truncate::invalidate_pages2(inode, pos / p, end / p)
}

fn invalidate_post(inode: &Inode, pos: u64, count: usize) {
    let p = PAGE_SIZE;
    if inode.i_mapping().nrpages() != 0
        && crate::mm::cache::truncate::invalidate_pages2(inode, pos / p, last(pos, count) / p)
            .is_err()
    {
        filemap::dio_warn_stale_pagecache(inode);
    }
}

/// Synchronous `O_DIRECT` write with buffered fallback for holes or uninitialized gaps.
pub fn write<O: DirectIoOps + ?Sized>(
    ops: &O,
    inode: &InodeRef,
    from: &mut IovSource<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    let count = from.len();
    let n = match invalidate_pages(inode, pos, count) {
        Err(KernelError::Busy) => 0,
        Err(e) => return Err(e),
        Ok(()) => direct_write(ops, inode, from, pos)?,
    };
    if from.is_empty() {
        return Ok(n);
    }
    fallback(ops, inode, from, pos, n)
}

fn direct_write<O: DirectIoOps + ?Sized>(
    ops: &O,
    inode: &InodeRef,
    from: &mut IovSource<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    let count = from.len();
    let end = pos + count as u64;
    if ops.mmu_private(inode) < end {
        return Ok(0);
    }
    let sb = inode.superblock().ok_or(KernelError::Io)?;
    let bdev = sb.bdev().ok_or(KernelError::Io)?;
    let r = blocksize(inode, pos, from.alignment())
        .and_then(|_| map_extents(ops, inode, pos, count, true))
        .and_then(|m| match m {
            Some(m) => {
                let _dio = inode.dio_guard();
                dio::direct_io_map(bdev, from, &m, ())
            }
            None => Ok(0),
        });
    let n = match r {
        Ok(n) => n,
        Err(e) => {
            ops.write_failed(inode, end);
            return Err(e);
        }
    };
    if n > 0 {
        invalidate_post(inode, pos, n);
        let at = pos + n as u64;
        if at > inode.get_size() {
            inode.set_size(at);
            crate::fs::pageio::fs_writeback::mark_inode_dirty(inode);
        }
        ops.post_write(inode, pos, at, true)?;
    }
    Ok(n)
}

fn fallback<O: DirectIoOps + ?Sized>(
    ops: &O,
    inode: &InodeRef,
    from: &mut IovSource<'_>,
    pos: u64,
    direct: usize,
) -> Result<usize, KernelError> {
    let short = |e| if direct > 0 { Ok(direct) } else { Err(e) };
    let at = pos + direct as u64;
    let n = match ops.buffered_write(inode, from, at) {
        Ok(0) => return Ok(direct),
        Ok(n) => n,
        Err(e) => return short(e),
    };
    let end = last(at, n);
    if let Err(e) = filemap::write_and_wait_range(inode, at, end) {
        return short(e);
    }
    let p = PAGE_SIZE;
    crate::mm::cache::truncate::invalidate_clean(inode, at / p, end / p);
    Ok(direct + n)
}

// Asynchronous direct I/O (io_uring)

struct FsAio {
    inner: Arc<dyn AsyncIo>,
    inode: core::ptr::NonNull<Inode>,
    cut: usize,
    post: Option<PostWrite>,
}

struct PostWrite {
    pos: u64,
    work: Arc<IrqSpinlock<Work>>,
    job: Arc<IrqSpinlock<Option<Job>>>,
}

type Job = (Arc<FsAio>, Result<usize, KernelError>);

impl PostWrite {
    fn new(pos: u64) -> Result<Self, KernelError> {
        let job: Arc<IrqSpinlock<Option<Job>>> = try_arc(IrqSpinlock::new(None))?;
        let j = job.clone();
        let work = Work::try_new(move || {
            let done = j.lock().take();
            if let Some((w, res)) = done {
                w.invalidate(&res);
                w.finish(res);
            }
        })
        .and_then(|w| try_arc(IrqSpinlock::new(w)))?;
        Ok(Self { pos, work, job })
    }
}

// SAFETY: `inode` is a shared borrow of a `Sync` inode kept alive by `inner`'s file.
unsafe impl Send for FsAio {}
// SAFETY: see above.
unsafe impl Sync for FsAio {}

impl FsAio {
    fn new(
        inner: Arc<dyn AsyncIo>,
        inode: &InodeRef,
        cut: usize,
        write: Option<u64>,
    ) -> Result<Arc<Self>, KernelError> {
        let post = write.map(PostWrite::new).transpose()?;
        inode.inode_dio_begin();
        let r = try_arc(Self {
            inner,
            inode: core::ptr::NonNull::from(&**inode),
            cut,
            post,
        });
        if r.is_err() {
            inode.inode_dio_end();
        }
        r
    }

    fn inode(&self) -> &Inode {
        // SAFETY: live while `inner` holds the file.
        unsafe { self.inode.as_ref() }
    }

    fn invalidate(&self, res: &Result<usize, KernelError>) {
        if let (Some(p), Ok(n)) = (&self.post, res)
            && *n > 0
        {
            invalidate_post(self.inode(), p.pos, *n);
        }
    }

    fn finish(self: Arc<Self>, res: Result<usize, KernelError>) {
        let inner = self.inner.clone();
        drop(self);
        inner.complete(res);
    }
}

impl Drop for FsAio {
    fn drop(&mut self) {
        self.inode().inode_dio_end();
    }
}

// SAFETY: `segs` are `inner`'s, pinned while `inner` lives, and `self`
// holds `inner`; `complete` defers the cache invalidation, which may
// sleep, to `SYSTEM_WQ`, and otherwise only ends `inner`.
unsafe impl AsyncIo for FsAio {
    fn segs(&self) -> &[PageSeg] {
        self.inner.segs()
    }

    fn complete(self: Arc<Self>, res: Result<usize, KernelError>) {
        let res = res.map(|n| n.min(self.cut));
        let cached = matches!(res, Ok(n) if n > 0) && self.inode().i_mapping().nrpages() != 0;
        if let Some(p) = self.post.as_ref().filter(|_| cached) {
            let (job, work) = (p.job.clone(), p.work.clone());
            *job.lock() = Some((self, res));
            SYSTEM_WQ.queue_work(work);
            return;
        }
        self.finish(res);
    }
}

fn io_len(io: &dyn AsyncIo) -> usize {
    io.segs().iter().map(|s| s.len as usize).sum()
}

/// Asynchronous `O_DIRECT` submission (`FileOps::dio_submit`).
pub fn submit<O: DirectIoOps + ?Sized>(
    ops: &O,
    file: &File,
    io: Arc<dyn AsyncIo>,
    pos: u64,
    write: bool,
    flags: RwFlags,
) -> Result<Option<usize>, KernelError> {
    if flags.nowait() {
        return Err(KernelError::OperationNotSupported);
    }
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    if write {
        write_async(ops, file, &inode, io, pos, flags)
    } else {
        read_async(ops, &inode, io, pos)
    }
}

fn read_async<O: DirectIoOps + ?Sized>(
    ops: &O,
    inode: &InodeRef,
    io: Arc<dyn AsyncIo>,
    pos: u64,
) -> Result<Option<usize>, KernelError> {
    let count = io_len(&*io);
    if count == 0 {
        return Ok(Some(0));
    }
    filemap::write_and_wait_range(inode, pos, last(pos, count))?;
    let lock = inode.lock();
    let size = inode.get_size();
    if pos >= size {
        return Ok(Some(0));
    }
    let sb = inode.superblock().ok_or(KernelError::Io)?;
    let bdev = sb.bdev().ok_or(KernelError::Io)?;
    let bs = blocksize(inode, pos, IovDest::async_io(&*io).alignment())?;
    filemap::write_and_wait_range(inode, pos, last(pos, count))?;
    let len = (size.next_multiple_of(bs) - pos).min(count as u64) as usize;
    let m = map_extents(ops, inode, pos, len, false)?.ok_or(KernelError::Io)?;
    let cut = (size - pos).min(count as u64) as usize;
    let w = FsAio::new(io, inode, cut, None)?;
    dio::submit_async_map(bdev, w, &m, len, false, RwFlags::empty())?;
    drop(lock);
    Ok(None)
}

fn write_async<O: DirectIoOps + ?Sized>(
    ops: &O,
    file: &File,
    inode: &InodeRef,
    io: Arc<dyn AsyncIo>,
    pos: u64,
    flags: RwFlags,
) -> Result<Option<usize>, KernelError> {
    let count = io_len(&*io);
    let sync = |io: &dyn AsyncIo| {
        file.write_iter(&mut IovSource::async_io(io), Some(pos), flags)
            .map(Some)
    };
    if count == 0
        || inode.is_sync()
        || flags.intersects(RwFlags::APPEND | RwFlags::DSYNC | RwFlags::SYNC)
    {
        return sync(&*io);
    }
    let lock = inode.lock();
    let sb = inode.superblock().ok_or(KernelError::Io)?;
    let bdev = sb.bdev().ok_or(KernelError::Io)?;
    let end = pos
        .checked_add(count as u64)
        .ok_or(KernelError::InvalidArgument)?;
    let fits = !inode.is_swapfile()
        && end <= inode.get_size()
        && ops.mmu_private(inode) >= end
        && inode.i_mapping().nrpages() == 0
        && inode.write_limit(pos, count) == Ok(count)
        && blocksize(inode, pos, IovSource::async_io(&*io).alignment()).is_ok();
    if !fits {
        drop(lock);
        return sync(&*io);
    }
    let Some(m) = map_extents(ops, inode, pos, count, true)? else {
        drop(lock);
        return sync(&*io);
    };
    crate::fs::dac::remove_privs(inode);
    inode.file_update_time();
    let w = FsAio::new(io, inode, count, Some(pos))?;
    dio::submit_async_map(bdev, w, &m, count, true, flags)?;
    drop(lock);
    Ok(None)
}
