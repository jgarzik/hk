//! Plugging: a task holds its bios back and sends them as a batch
//! (Linux block/blk-core.c blk_start_plug/blk_finish_plug, blk-mq.c
//! blk_add_rq_to_plug and blk_mq_flush_plug_list, blk-merge.c
//! blk_attempt_plug_merge)
//!
//! While [`blk_plug`] runs a closure (Linux blk_start_plug ...
//! blk_finish_plug, the outermost plug wins), bios a task submits to
//! a blk-mq queue wait on its plug instead of going out one by one. A
//! bio that continues the last one held for the same queue, or ends
//! where it starts, merges into its request when the queue's limits
//! allow (back and front merges; Linux blk_attempt_bio_merge). The plug
//! goes out when it holds `BLK_MAX_REQUEST_COUNT` requests, or its last
//! request reaches `BLK_PLUG_FLUSH_SIZE`, at the finish, and whenever
//! the task is about to sleep (Linux sched_submit_work: a task may wait
//! for something only its held bios would bring). Going out queues each
//! queue's run of bios on the CPU's software queue at once, so the
//! hardware queue is dispatched and the device notified once; on the
//! way to sleep kblockd does that run (Linux blk_flush_plug(plug,
//! true)), so no driver call or end_io runs inside `schedule()`.
//!
//! Bio-based queues, flushes and the writes of a FUA sequence are never
//! plugged (Linux: blk_mq_submit_bio only, op_is_flush bypasses it).
//!
//! ## Locking
//!
//! A plug is reached only by its task: `Task.plug` points at it while
//! it is the active one (Linux current->plug), set and read by the task
//! itself, also from `schedule()` on the way to sleep (no spin lock is
//! held there, `might_sleep` checked). Going out takes the software and
//! hardware queue locks as any submission does.

use alloc::boxed::Box;
use core::sync::atomic::Ordering;

use super::bio::{Bio, BioFlags, BioOp, bio_io_error};
use super::queue::RequestQueue;
use super::request::{Request, RequestList};
use crate::task::current::current;

/// Requests a plug holds before it goes out (Linux BLK_MAX_REQUEST_COUNT,
/// twice that for bios to several queues)
const BLK_MAX_REQUEST_COUNT: usize = 32;
/// A last request this big sends the plug out (Linux BLK_PLUG_FLUSH_SIZE)
const BLK_PLUG_FLUSH_SIZE: u64 = 128 * 1024;

/// A task's plug (Linux struct blk_plug)
pub struct BlkPlug {
    /// Requests held, oldest first (Linux mq_list)
    list: RequestList,
    /// Requests in `list`
    count: usize,
    /// They are for more than one queue
    multiple_queues: bool,
}

/// Run `f` with the current task's bios plugged, then send what is
/// held (Linux blk_start_plug ... blk_finish_plug). The plug lives in
/// this frame and is unhooked before it returns, so nothing can keep
/// it past its life; within an active plug, `f` just runs
pub fn blk_plug<R>(f: impl FnOnce() -> R) -> R {
    let t = current();
    if !t.plug.load(Ordering::Relaxed).is_null() {
        return f();
    }
    let mut plug = BlkPlug {
        list: RequestList::new(),
        count: 0,
        multiple_queues: false,
    };
    let p = &raw mut plug;
    t.plug.store(p, Ordering::Relaxed);
    // Clear `current().plug` on every exit (including panic unwind) BEFORE
    // flushing (Linux `blk_finish_plug`), so a synchronous `end_io`
    // resubmission during flush cannot alias `&mut BlkPlug` or leave an
    // orphaned bio in the dying plug.
    let guard = crate::util::scope::ScopeGuard::new(|()| {
        current()
            .plug
            .store(core::ptr::null_mut(), Ordering::Relaxed);
    });
    let r = f();
    drop(guard);
    flush(&mut plug, false);
    r
}

/// Drain the requests from `p` into a local list so `&mut BlkPlug` is not held
/// across driver submission or synchronous `end_io` callbacks.
fn take_plug_list(p: &mut BlkPlug) -> RequestList {
    p.count = 0;
    p.multiple_queues = false;
    core::mem::take(&mut p.list)
}

/// Send `l` (extracted from a plug, Linux blk_mq_flush_plug_list): each
/// queue's consecutive requests as one batch; from a task about to sleep
/// (`from_schedule`) kblockd runs the hardware queues.
fn send_list(mut l: RequestList, from_schedule: bool) {
    let mut run = RequestList::new();
    let mut q = 0;
    while let Some(r) = l.pop() {
        if r.plug_q != q && !run.is_empty() {
            send(q, &mut run, from_schedule);
        }
        q = r.plug_q;
        run.push(r);
    }
    if !run.is_empty() {
        send(q, &mut run, from_schedule);
    }
}

/// Send what a plug holds (Linux blk_mq_flush_plug_list)
fn flush(p: &mut BlkPlug, from_schedule: bool) {
    let l = take_plug_list(p);
    send_list(l, from_schedule);
}

/// Queue `run`, requests for the queue at address `q`
fn send(q: usize, run: &mut RequestList, from_schedule: bool) {
    // SAFETY: `hold` took `q` from a live queue; its disk outlives the
    // requests submitted to it (the submitter keeps its block device until
    // they complete), and they are still held
    let q = unsafe { &*crate::util::addr::word::<RequestQueue>(q as u64).cast_const() };
    match q.mq_arc() {
        Some(mq) => mq.submit_list(run, from_schedule),
        None => unreachable!("plugged request for a bio-based queue"),
    }
}

/// The current task is about to sleep: send its plug (Linux
/// sched_submit_work -> blk_flush_plug(plug, true)): its requests go on
/// their software queues and kblockd dispatches them, so no driver
/// call or end_io runs inside `schedule()`. The plug stays active
pub fn flush_on_sleep() {
    let p = current().plug.load(Ordering::Relaxed);
    if p.is_null() {
        return;
    }
    // Extract the list before dropping `&mut BlkPlug` so nothing aliases
    // the plug during dispatch.
    let list = {
        // SAFETY: an active plug is in a `blk_plug` frame of this task,
        // unhooked before that returns; only this task reaches it, and it
        // is in the scheduler, not in a plug operation (none sleeps)
        let plug = unsafe { &mut *p };
        if plug.count == 0 {
            return;
        }
        take_plug_list(plug)
    };
    send_list(list, true);
}

/// Hold `bio` for `q` on the current task's plug, merged into a held
/// request if it can be; it comes back if there is no plug (Linux
/// blk_mq_submit_bio: blk_attempt_plug_merge, blk_add_rq_to_plug)
pub fn hold(q: &RequestQueue, bio: Box<Bio>) -> Result<(), Box<Bio>> {
    let p = current().plug.load(Ordering::Relaxed);
    if p.is_null() {
        return Err(bio);
    }
    let plug_q = core::ptr::from_ref(q) as usize;
    // Try merging into the last held request under a short-lived `&mut BlkPlug`
    // borrow before allocating a new `Request`.
    let bio = {
        // SAFETY: as in `flush_on_sleep`; only this task accesses `p`, and
        // no callbacks run while this borrow is live.
        let plug = unsafe { &mut *p };
        match plug.list.last_mut() {
            Some(last) if last.plug_q == plug_q => match merge(q, last, bio) {
                Ok(()) => return Ok(()),
                Err(b) => b,
            },
            _ => bio,
        }
    };
    // Take a request slot before allocating/holding (Linux
    // blk_mq_get_new_requests before blk_add_rq_to_plug), with no `&mut
    // BlkPlug` live so synchronous `bio_io_error` resubmission cannot alias.
    let ctx = if let Some(mq) = q.mq() {
        let Some(cpu) = mq.alloc_ctx(bio.flags) else {
            bio_io_error(bio, crate::util::error::KernelError::WouldBlock);
            return Ok(());
        };
        cpu
    } else {
        0
    };
    let mut rq = Request::new(bio);
    rq.ctx = ctx;
    rq.plug_q = plug_q;
    // Flush an overfull plug outside `&mut BlkPlug`, then re-borrow `p` to
    // push `rq`.
    let to_flush = {
        // SAFETY: as above; borrow ends before `send_list`.
        let plug = unsafe { &mut *p };
        let limit = if plug.multiple_queues {
            2 * BLK_MAX_REQUEST_COUNT
        } else {
            BLK_MAX_REQUEST_COUNT
        };
        let big = plug
            .list
            .last_mut()
            .is_some_and(|l| l.nr_sectors() << 9 >= BLK_PLUG_FLUSH_SIZE);
        (plug.count >= limit || big).then(|| take_plug_list(plug))
    };
    if let Some(list) = to_flush {
        send_list(list, false);
    }
    // SAFETY: `blk_plug` still owns `p` on this task's stack.
    let plug = unsafe { &mut *p };
    if plug.list.last_mut().is_some_and(|l| l.plug_q != plug_q) {
        plug.multiple_queues = true;
    }
    plug.list.push(rq);
    plug.count += 1;
    Ok(())
}

/// Merge `bio` into `rq`, behind it or in front, within `q`'s limits
/// (Linux blk_rq_merge_ok, ll_back_merge_fn, ll_front_merge_fn); it comes
/// back if it does not fit
fn merge(q: &RequestQueue, rq: &mut Request, bio: Box<Bio>) -> Result<(), Box<Bio>> {
    let lim = &q.limits;
    let ok = rq.op() == bio.op
        && rq.op() != BioOp::Flush
        && (rq.flags() ^ bio.flags)
            .difference(BioFlags::NOWAIT)
            .is_empty()
        && rq.nr_sectors() + bio.sectors() <= u64::from(lim.max_sectors)
        && rq.nr_segs() + bio.segs.len() <= lim.max_segments as usize;
    if !ok {
        return Err(bio);
    }
    if rq.sector() + rq.nr_sectors() == bio.sector {
        rq.push_back(bio);
        return Ok(());
    }
    if bio.sector + bio.sectors() == rq.sector() {
        rq.push_front(bio);
        return Ok(());
    }
    Err(bio)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::queue::{BlockDriver, QueueLimits, WriteCache};
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    struct Nop;

    impl BlockDriver for Nop {
        fn submit_bio(&self, _bio: Box<Bio>) {}
    }

    fn queue(max_sectors: u32, max_segments: u32) -> RequestQueue {
        let lim = QueueLimits {
            max_sectors,
            max_segments,
            ..QueueLimits::default()
        };
        RequestQueue::new_bio(Arc::new(Nop), lim, WriteCache::Through)
    }

    /// A read of `pages` pages at `sector`
    fn bio(sector: u64, pages: usize) -> Box<Bio> {
        let mut b = Bio::new(BioOp::Read, sector);
        for i in 0..pages {
            b.add_seg(0x1000 * (sector + i as u64), 0, 4096);
        }
        b
    }

    fn sectors(rq: &Request) -> Vec<u64> {
        rq.bios().map(|b| b.sector).collect()
    }

    #[test]
    fn back_and_front_merges() {
        let q = queue(1024, 32);
        let mut rq = Request::new(bio(16, 2));
        assert!(merge(&q, &mut rq, bio(32, 1)).is_ok());
        assert!(merge(&q, &mut rq, bio(8, 1)).is_ok());
        assert_eq!(sectors(&rq), [8, 16, 32]);
        assert_eq!((rq.nr_sectors(), rq.nr_segs()), (32, 4));
        assert_eq!(rq.segs().count(), 4);
        // Not adjacent, another op, another flag: refused
        assert!(merge(&q, &mut rq, bio(48, 1)).is_err());
        let mut w = bio(40, 1);
        w.op = BioOp::Write;
        assert!(merge(&q, &mut rq, w).is_err());
        let mut f = bio(40, 1);
        f.flags = BioFlags::FUA;
        assert!(merge(&q, &mut rq, f).is_err());
        // NOWAIT does not keep bios apart
        let mut n = bio(40, 1);
        n.flags = BioFlags::NOWAIT;
        assert!(merge(&q, &mut rq, n).is_ok());
    }

    /// A front merge keeps the request's own state on the `Request`: the
    /// software queue whose hardware queue counted its tag, its plug queue
    /// and its flags (NOWAIT may differ between the two bios)
    #[test]
    fn front_merge_keeps_request_state() {
        let q = queue(1024, 32);
        let mut rq = Request::new(bio(16, 1));
        rq.ctx = 3;
        rq.plug_q = 0x1234;
        let mut b = bio(8, 1);
        b.flags = BioFlags::NOWAIT;
        assert!(merge(&q, &mut rq, b).is_ok());
        assert_eq!(sectors(&rq), [8, 16]);
        assert_eq!(
            (rq.ctx, rq.plug_q, rq.flags()),
            (3, 0x1234, BioFlags::empty())
        );
    }

    #[test]
    fn merges_within_limits() {
        // 16 sectors (two pages) at most
        let q = queue(16, 32);
        let mut rq = Request::new(bio(0, 1));
        assert!(merge(&q, &mut rq, bio(8, 1)).is_ok());
        assert!(merge(&q, &mut rq, bio(16, 1)).is_err());
        // Two segments at most
        let q = queue(1024, 2);
        let mut rq = Request::new(bio(0, 2));
        assert!(merge(&q, &mut rq, bio(16, 1)).is_err());
    }

    #[test]
    fn request_ends_bio_by_bio() {
        use core::sync::atomic::AtomicU32;
        static ENDED: AtomicU32 = AtomicU32::new(0);
        fn done(b: Box<Bio>) {
            assert_eq!(b.status, Err(crate::util::error::KernelError::Io));
            assert_eq!((b.sectors(), b.segs.len()), (8, 1));
            ENDED.fetch_add(1, Ordering::Relaxed);
        }
        let q = queue(1024, 32);
        let mut head = bio(0, 1);
        head.end_io = Some(crate::block::bio::BioEndIo::from_fn(done));
        let mut rq = Request::new(head);
        for s in [8, 16] {
            let mut b = bio(s, 1);
            b.end_io = Some(crate::block::bio::BioEndIo::from_fn(done));
            assert!(merge(&q, &mut rq, b).is_ok());
        }
        rq.set_status(Err(crate::util::error::KernelError::Io));
        rq.complete();
        assert_eq!(ENDED.load(Ordering::Relaxed), 3);
        // complete_with_error too (Linux blk_mq_end_request with an error)
        let mut head = bio(0, 1);
        head.end_io = Some(crate::block::bio::BioEndIo::from_fn(done));
        let mut rq = Request::new(head);
        let mut b = bio(8, 1);
        b.end_io = Some(crate::block::bio::BioEndIo::from_fn(done));
        assert!(merge(&q, &mut rq, b).is_ok());
        rq.complete_with_error(crate::util::error::KernelError::Io);
        assert_eq!(ENDED.load(Ordering::Relaxed), 5);
    }
}
