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
use super::request::{Request, RqEndIo, RqRefCb};

/// How long written data may wait for others' data before its flush
/// goes out anyway (Linux FLUSH_PENDING_TIMEOUT, 5 s)
const FLUSH_PENDING_TIMEOUT_NS: u64 = 5_000_000_000;

/// One hardware queue's post-flush state (Linux struct blk_flush_queue,
/// one per hctx): FUA writes whose data is done share flushes
pub(super) struct FlushQueue(IrqSpinlock<FqState>);

/// Preallocated shared flush token: a `Box<Bio>` for bio-based queues or a
/// `Box<Request>` for blk-mq queues (Linux `fq->flush_rq`), recycled across
/// completions so hardirq post-flushes never allocate.
enum FlushToken {
    Bio(Box<Bio>),
    Rq(Box<Request>),
}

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
    flush: Option<FlushToken>,
    /// Address of the owning `RequestQueue`, latched when a flush is kicked.
    q: usize,
}

impl FlushQueue {
    fn new(is_mq: bool) -> Self {
        let bio = Bio::new(BioOp::Flush, 0);
        let flush = if is_mq {
            FlushToken::Rq(Request::new(bio))
        } else {
            FlushToken::Bio(bio)
        };
        Self(IrqSpinlock::new(FqState {
            pending: BioList::new(),
            since: 0,
            running: BioList::new(),
            data_in_flight: 0,
            flush: Some(flush),
            q: 0,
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
pub(super) fn flush_queues(n: usize, is_mq: bool) -> Vec<FlushQueue> {
    (0..n.max(1)).map(|_| FlushQueue::new(is_mq)).collect()
}

impl FqState {
    /// The flush to send, if one should go now (Linux blk_kick_flush):
    /// none in flight (C1), writes waiting, and no FUA data in flight
    /// that it could also serve (C2) unless the oldest waited too long
    /// (C3). Its writes move to `running`.
    fn kick(&mut self, fq: &FlushQueue, q: usize) -> Option<FlushToken> {
        if self.flush.is_none() || self.pending.is_empty() {
            return None;
        }
        if self.data_in_flight > 0
            && crate::time::monotonic_ns().saturating_sub(self.since) < FLUSH_PENDING_TIMEOUT_NS
        {
            return None;
        }
        self.q = q;
        self.running = core::mem::take(&mut self.pending);
        let mut token = self.flush.take()?;
        match &mut token {
            FlushToken::Bio(f) => {
                f.status = Ok(());
                // SAFETY: `fq` lives in `RequestQueue.fqs`, which outlives every
                // bio submitted to it (including this shared flush).
                f.end_io = Some(unsafe { BioEndIo::from_ref::<FqFlushBioDone, FlushQueue>(fq) });
            }
            FlushToken::Rq(rq) => {
                rq.set_status(Ok(()));
                // SAFETY: `fq` lives in `RequestQueue.fqs`, which outlives every
                // request submitted to it (including this shared flush).
                rq.end_io = Some(unsafe { RqEndIo::from_ref::<FqFlushRqDone, FlushQueue>(fq) });
            }
        }
        Some(token)
    }
}

/// Send a flush `kick` picked (no flush queue lock held)
fn send_flush(q: usize, f: Option<FlushToken>) {
    let Some(f) = f else { return };
    // SAFETY: `q` came from a write's live queue, whose disk outlives the bios
    // submitted to it, this flush's writes among them.
    let rq_queue = unsafe { &*(q as *const RequestQueue) };
    // A blk-mq dispatch takes only IRQ-safe queue locks and does not allocate
    // (the flush `Request` is preallocated): fine in hardirq.
    match f {
        FlushToken::Bio(bio) => rq_queue.dispatch(bio),
        FlushToken::Rq(rq) => rq_queue.dispatch_rq(rq),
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
        send_flush(q, f);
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

/// Common completion path for a shared flush (bio-based or blk-mq): recycle
/// the preallocated token, kick the next flush if writes are waiting, and end
/// every write this flush served.
fn finish_flush(fq: &FlushQueue, status: Result<(), KernelError>, token: FlushToken) {
    let (q, mut done, next, fq_idle) = {
        let mut st = fq.0.lock();
        let q = st.q;
        st.flush = Some(token);
        let done = core::mem::take(&mut st.running);
        let next = st.kick(fq, q);
        let fq_idle = st.data_in_flight == 0
            && st.pending.is_empty()
            && st.running.is_empty()
            && st.flush.is_some();
        (q, done, next, fq_idle)
    };
    send_flush(q, next);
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

struct FqFlushBioDone;

impl BioRefCb<FlushQueue> for FqFlushBioDone {
    fn complete(f: Box<Bio>, fq: &FlushQueue) {
        let status = f.status;
        finish_flush(fq, status, FlushToken::Bio(f));
    }
}

struct FqFlushRqDone;

impl RqRefCb<FlushQueue> for FqFlushRqDone {
    fn complete(rq: Box<Request>, fq: &FlushQueue) {
        let status = rq.status();
        finish_flush(fq, status, FlushToken::Rq(rq));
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

    /// A blk-mq post-flush queue preallocates a `Request` flush token and
    /// recycles it across consecutive shared flushes without reallocating.
    #[test]
    fn mq_postflushes_coalesce_and_recycle_request() {
        use crate::block::blk_mq::{BlkMq, MqOps, Queued};
        use crate::block::request::RequestList;

        struct HoldMq {
            held: Vec<Box<Request>>,
            done: RequestList,
            log: Arc<Spinlock<Vec<BioOp>>>,
            /// Set to the sector of the next request to complete (`Some(s)`).
            complete_sector: Arc<Spinlock<Option<u64>>>,
        }

        impl MqOps for HoldMq {
            fn queue_rq(&mut self, rq: Box<Request>) -> Queued {
                self.log.lock().push(rq.op());
                self.held.push(rq);
                Queued::Started
            }
            fn commit(&mut self) {}
            fn complete(&mut self, done: &mut RequestList) {
                if let Some(target) = self.complete_sector.lock().take()
                    && let Some(i) = self.held.iter().position(|r| r.sector() == target)
                {
                    let r = self.held.remove(i);
                    self.done.push(r);
                }
                done.append(&mut self.done);
            }
            fn depth(&self) -> usize {
                8
            }
            fn into_any(self: Box<Self>) -> Box<dyn core::any::Any + Send> {
                self
            }
        }

        static MQ_OWNED: Spinlock<Vec<u64>> = Spinlock::new(Vec::new());
        fn mq_owner_seen(bio: Box<Bio>) {
            assert!(bio.status.is_ok());
            MQ_OWNED.lock().push(bio.sector);
        }

        MQ_OWNED.lock().clear();
        let log = Arc::new(Spinlock::new(Vec::new()));
        let complete_sector = Arc::new(Spinlock::new(None));
        let ops = HoldMq {
            held: Vec::new(),
            done: RequestList::new(),
            log: log.clone(),
            complete_sector: complete_sector.clone(),
        };
        let mq = BlkMq::new(alloc::vec![Box::new(ops) as Box<dyn MqOps>]).unwrap();
        let q = RequestQueue::new_mq_arc(mq.clone(), QueueLimits::default(), WriteCache::Back);

        let write = |sector| {
            let mut b = Bio::new(BioOp::Write, sector);
            b.flags = BioFlags::FUA;
            b.end_io = Some(BioEndIo::from_fn(mq_owner_seen));
            q.submit(b);
        };
        let end = |sector: u64| {
            *complete_sector.lock() = Some(sector);
            mq.complete(0);
        };

        let (w, f) = (BioOp::Write, BioOp::Flush);
        write(8);
        write(16);
        end(8);
        // 16 is still in flight: 8 waits to share its flush
        assert_eq!(*log.lock(), [w, w]);
        end(16);
        assert_eq!(*log.lock(), [w, w, f]);
        // While the first flush is in flight, 24 waits for the recycled flush request
        write(24);
        end(24);
        assert_eq!(*log.lock(), [w, w, f, w]);
        // Complete first flush (sector 0): ends 8 & 16 and kicks the recycled flush for 24
        end(0);
        assert_eq!(*MQ_OWNED.lock(), [8, 16]);
        assert_eq!(*log.lock(), [w, w, f, w, f]);
        // Complete recycled second flush: ends 24 and leaves the flush queue idle
        end(0);
        assert_eq!(*MQ_OWNED.lock(), [8, 16, 24]);
        assert!(q.fqs[0].is_idle());
    }
}
