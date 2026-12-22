//! Block layer flush / FUA post-flush state machine
//!
//! Linux reference: `block/blk-flush.c`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::sync::IrqSpinlock;
use crate::util::error::KernelError;
use crate::util::kalloc::box_nofail;

use super::bio::{Bio, BioBoxCb, BioEndIo, BioList, BioOp, BioRefCb, bio_endio};
use super::blk_mq::BlkMq;
use super::queue::RequestQueue;

/// How long written data may wait for others' data before its flush
/// goes out anyway (Linux FLUSH_PENDING_TIMEOUT, 5 s)
const FLUSH_PENDING_TIMEOUT_NS: u64 = 5_000_000_000;

/// One hardware queue's post-flush state (Linux struct blk_flush_queue,
/// one per hctx): FUA writes whose data is done share flushes
pub(super) struct FlushQueue(IrqSpinlock<FqState>);

struct FqState {
    /// Writes whose data is done, waiting for the next flush (Linux
    /// flush_queue[flush_pending_idx])
    pending: BioList,
    /// When the first of `pending` came (Linux flush_pending_since)
    since: u64,
    /// Writes the flush in flight serves (Linux
    /// flush_queue[flush_running_idx])
    running: BioList,
    /// FUA writes whose data is in flight (Linux flush_data_in_flight)
    data_in_flight: usize,
    /// The flush, allocated with the queue, while not in flight (Linux
    /// fq->flush_rq)
    flush: Option<Box<Bio>>,
}

impl FlushQueue {
    fn new() -> Self {
        Self(IrqSpinlock::new(FqState {
            pending: BioList::new(),
            since: 0,
            running: BioList::new(),
            data_in_flight: 0,
            flush: Some(Bio::new(BioOp::Flush, 0)),
        }))
    }

    pub(super) fn is_idle(&self) -> bool {
        let st = self.0.lock();
        st.data_in_flight == 0
            && st.pending.is_empty()
            && st.running.is_empty()
            && st.flush.is_some()
    }
}

/// One flush queue per hardware queue (one for a bio-based queue)
pub(super) fn flush_queues(n: usize) -> Vec<FlushQueue> {
    (0..n.max(1)).map(|_| FlushQueue::new()).collect()
}

impl FqState {
    /// The flush to send, if one should go now (Linux blk_kick_flush):
    /// none in flight (C1), writes waiting, and no FUA data in flight
    /// that it could also serve (C2) unless the oldest waited too long
    /// (C3). Its writes move to `running`; the flush carries its flush
    /// queue and `q`, the queue that owns it
    fn kick(&mut self, fq: &FlushQueue, q: usize) -> Option<Box<Bio>> {
        if self.flush.is_none() || self.pending.is_empty() {
            return None;
        }
        if self.data_in_flight > 0
            && crate::time::monotonic_ns().saturating_sub(self.since) < FLUSH_PENDING_TIMEOUT_NS
        {
            return None;
        }
        self.running = core::mem::take(&mut self.pending);
        let mut f = self.flush.take()?;
        f.status = Ok(());
        // SAFETY: `fq` lives in `RequestQueue.fqs`, which outlives every
        // bio submitted to it (including this shared flush).
        f.end_io = Some(unsafe { BioEndIo::from_ref::<FqFlushDone, FlushQueue>(fq) });
        f.plug_q = q;
        Some(f)
    }
}

/// Send a flush `kick` picked (no flush queue lock held)
fn send_flush(f: Option<Box<Bio>>) {
    if let Some(f) = f {
        // SAFETY: `kick` took `plug_q` from a write's live queue, whose
        // disk outlives the bios submitted to it, this flush's writes
        // among them
        let q = unsafe { &*(f.plug_q as *const RequestQueue) };
        // A blk-mq dispatch only takes IRQ-safe queue locks: fine in
        // hardirq
        q.dispatch(f);
    }
}

impl RequestQueue {
    /// A FUA write on a cache without FUA: the write, then a flush it
    /// shares with the writes done meanwhile, then the owner's
    /// completion with the first error (Linux blk-flush.c: REQ_FSEQ_DATA
    /// | REQ_FSEQ_POSTFLUSH through the submitting CPU's hctx flush
    /// queue). The sequence is allocated here, in the submitter's
    /// context, so completions allocate nothing.
    pub(super) fn postflush(&self, mut bio: Box<Bio>) {
        let h = self
            .mq()
            .map_or(0, BlkMq::this_hctx)
            .min(self.fqs.len() - 1);
        let seq = box_nofail(FlushSeq {
            saved: bio.end_io.take(),
            q: core::ptr::from_ref(self) as usize,
            h,
        });
        {
            let mut st = self.fqs[h].0.lock();
            if self.dying.load(Ordering::Acquire) {
                drop(st);
                bio.status = Err(KernelError::NoDevice);
                bio.end_io = seq.saved;
                return bio_endio(bio);
            }
            st.data_in_flight += 1;
        }
        bio.end_io = Some(BioEndIo::from_box::<FlushDataDone, FlushSeq>(seq));
        self.dispatch(bio);
    }
}

/// A FUA write's sequence, owned by the write until it ends
struct FlushSeq {
    /// The write's own completion, restored before it runs
    saved: Option<BioEndIo>,
    /// Address of its queue (which outlives it) and its flush queue
    /// there
    q: usize,
    h: usize,
}

struct FlushDataDone;

impl BioBoxCb<FlushSeq> for FlushDataDone {
    /// The data of a post-flush write is done (any context): a failed write
    /// ends now, a good one waits for the next flush (Linux
    /// mq_flush_data_end_io, blk_flush_complete_seq)
    fn complete(mut bio: Box<Bio>, seq: Box<FlushSeq>) {
        let (q, h) = (seq.q, seq.h);
        // SAFETY: the queue outlives its bios (FlushSeq.q)
        let rq = unsafe { &*(q as *const RequestQueue) };
        let fq = &rq.fqs[h];
        let failed = bio.status.is_err();
        let (f, done_bio, fq_idle) = {
            let mut st = fq.0.lock();
            st.data_in_flight -= 1;
            let done_bio = if failed {
                bio.end_io = seq.saved;
                Some(bio)
            } else {
                bio.end_io = Some(BioEndIo::from_box::<FlushPostDone, FlushSeq>(seq));
                if st.pending.is_empty() {
                    st.since = crate::time::monotonic_ns();
                }
                st.pending.push(bio);
                None
            };
            let f = st.kick(fq, q);
            let fq_idle = st.data_in_flight == 0
                && st.pending.is_empty()
                && st.running.is_empty()
                && st.flush.is_some();
            (f, done_bio, fq_idle)
        };
        send_flush(f);
        if let Some(bio) = done_bio {
            bio_endio(bio);
        }
        if fq_idle && rq.dying.load(Ordering::Acquire) {
            rq.drain_wq.wake_all();
        }
    }
}

struct FlushPostDone;

impl BioBoxCb<FlushSeq> for FlushPostDone {
    /// Give the write its own completion back and run it
    fn complete(mut bio: Box<Bio>, seq: Box<FlushSeq>) {
        bio.end_io = seq.saved;
        bio_endio(bio);
    }
}

struct FqFlushDone;

impl BioRefCb<FlushQueue> for FqFlushDone {
    /// A shared flush is done (any context): the writes it served end, with
    /// its error if any, and the next goes out if writes wait (Linux
    /// flush_end_io)
    fn complete(f: Box<Bio>, fq: &FlushQueue) {
        let (status, q) = (f.status, f.plug_q);
        let (mut done, next, fq_idle) = {
            let mut st = fq.0.lock();
            st.flush = Some(f);
            let done = core::mem::take(&mut st.running);
            let next = st.kick(fq, q);
            let fq_idle = st.data_in_flight == 0
                && st.pending.is_empty()
                && st.running.is_empty()
                && st.flush.is_some();
            (done, next, fq_idle)
        };
        send_flush(next);
        while let Some(mut bio) = done.pop() {
            bio.status = status;
            bio_endio(bio);
        }
        if fq_idle {
            // SAFETY: `q` outlives its flush queues (`FlushSeq.q` / `kick`).
            let rq = unsafe { &*(q as *const RequestQueue) };
            if rq.dying.load(Ordering::Acquire) {
                rq.drain_wq.wake_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::bio::{BioFlags, BioU64Cb};
    use crate::block::queue::{BlockDriver, QueueLimits, WriteCache};
    use crate::sync::Spinlock;
    use alloc::sync::Arc;

    /// A bio-based driver that logs each bio's operation and flags, and
    /// fails the ones in `fail`
    struct LogDrv {
        log: Spinlock<Vec<(BioOp, BioFlags)>>,
        fail: Vec<BioOp>,
    }

    impl BlockDriver for LogDrv {
        fn submit_bio(&self, mut bio: Box<Bio>) {
            self.log.lock().push((bio.op, bio.flags));
            if self.fail.contains(&bio.op) {
                bio.status = Err(KernelError::Io);
            }
            bio_endio(bio);
        }
    }

    /// The owner's view of a completion: (calls, last status)
    static DONE: Spinlock<(u32, Option<Result<(), KernelError>>)> = Spinlock::new((0, None));

    struct OwnerDone;

    impl BioU64Cb for OwnerDone {
        fn complete(bio: Box<Bio>, tag: u64) {
            assert_eq!(tag, 77);
            let mut d = DONE.lock();
            d.0 += 1;
            d.1 = Some(bio.status);
        }
    }

    /// One FUA write through a queue: what the driver saw and what the
    /// owner got
    fn fua_write(
        cache: WriteCache,
        fail: Vec<BioOp>,
    ) -> (
        Vec<(BioOp, BioFlags)>,
        (u32, Option<Result<(), KernelError>>),
    ) {
        let drv = Arc::new(LogDrv {
            log: Spinlock::new(Vec::new()),
            fail,
        });
        let q = RequestQueue::new_bio(drv.clone(), QueueLimits::default(), cache);
        *DONE.lock() = (0, None);
        let mut b = Bio::new(BioOp::Write, 8);
        b.flags = BioFlags::FUA;
        b.end_io = Some(BioEndIo::from_u64::<OwnerDone>(77));
        q.submit(b);
        let log = drv.log.lock().clone();
        (log, *DONE.lock())
    }

    #[test]
    fn fua_becomes_postflush() {
        let w = (BioOp::Write, BioFlags::empty());
        let f = (BioOp::Flush, BioFlags::empty());
        // A cache without FUA: the write, then a flush, then the owner
        let (log, done) = fua_write(WriteCache::Back, Vec::new());
        assert_eq!(log, [w, f]);
        assert_eq!(done, (1, Some(Ok(()))));
        // No cache: FUA means nothing
        let (log, done) = fua_write(WriteCache::Through, Vec::new());
        assert_eq!(log, [w]);
        assert_eq!(done, (1, Some(Ok(()))));
        // A cache with FUA: the driver gets it
        let (log, done) = fua_write(WriteCache::BackFua, Vec::new());
        assert_eq!(log, [(BioOp::Write, BioFlags::FUA)]);
        assert_eq!(done, (1, Some(Ok(()))));
        // A failed write is not flushed; a failed flush fails the write
        let (log, done) = fua_write(WriteCache::Back, alloc::vec![BioOp::Write]);
        assert_eq!(log, [w]);
        assert_eq!(done, (1, Some(Err(KernelError::Io))));
        let (log, done) = fua_write(WriteCache::Back, alloc::vec![BioOp::Flush]);
        assert_eq!(log, [w, f]);
        assert_eq!(done, (1, Some(Err(KernelError::Io))));
    }

    /// A bio-based driver that logs each bio and holds it for the test
    /// to end
    struct HoldDrv {
        held: Spinlock<Vec<Box<Bio>>>,
        log: Spinlock<Vec<BioOp>>,
    }

    impl BlockDriver for HoldDrv {
        fn submit_bio(&self, bio: Box<Bio>) {
            self.log.lock().push(bio.op);
            self.held.lock().push(bio);
        }
    }

    static OWNED: Spinlock<Vec<u64>> = Spinlock::new(Vec::new());

    fn owner_seen(bio: Box<Bio>) {
        assert!(bio.status.is_ok());
        OWNED.lock().push(bio.sector);
    }

    #[test]
    fn postflushes_coalesce() {
        let drv = Arc::new(HoldDrv {
            held: Spinlock::new(Vec::new()),
            log: Spinlock::new(Vec::new()),
        });
        let q = RequestQueue::new_bio(drv.clone(), QueueLimits::default(), WriteCache::Back);
        let write = |sector| {
            let mut b = Bio::new(BioOp::Write, sector);
            b.flags = BioFlags::FUA;
            b.end_io = Some(BioEndIo::from_fn(owner_seen));
            q.submit(b);
        };
        // End the held bio for `sector` (a flush is at sector 0)
        let end = |sector: u64| {
            let b = {
                let mut h = drv.held.lock();
                let i = h.iter().position(|b| b.sector == sector).unwrap();
                h.remove(i)
            };
            bio_endio(b);
        };
        let (w, f) = (BioOp::Write, BioOp::Flush);
        write(8);
        write(16);
        end(8);
        // 16's data is in flight: 8 waits to share its flush
        assert_eq!(*drv.log.lock(), [w, w]);
        end(16);
        assert_eq!(*drv.log.lock(), [w, w, f]);
        // One flush at a time: 24 waits for the next
        write(24);
        end(24);
        assert_eq!(*drv.log.lock(), [w, w, f, w]);
        end(0);
        assert_eq!(*OWNED.lock(), [8, 16]);
        assert_eq!(*drv.log.lock(), [w, w, f, w, f]);
        end(0);
        assert_eq!(*OWNED.lock(), [8, 16, 24]);
        assert!(drv.held.lock().is_empty());
    }
}
