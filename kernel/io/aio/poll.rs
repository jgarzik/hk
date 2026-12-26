//! IOCB_CMD_POLL (Linux fs/aio.c aio_poll, aio_poll_wake,
//! aio_poll_complete_work, aio_poll_cancel)
//!
//! The request polls its file once with a table that puts one entry of
//! its own on the file's wait queue (a second queue is EINVAL, as Linux
//! "multiple wait queues per file are not supported"). Ready at once: it
//! completes within io_submit. Otherwise it waits, cancellable: a
//! wakeup whose events it waits for (or any unkeyed wakeup) queues its
//! work item, which polls again in thread context and, ready or
//! cancelled, takes the entry off the queue and completes with the
//! ready events (0 when cancelled). A wakeup while the work is queued
//! makes it run once more (Linux work_need_resched).
//!
//! Locks: the request's `reg` (sleeping: held by the submission across
//! the file's poll, which may sleep, so the work waits for it) -> the
//! context's `active` list -> the entry's wait queue head -> the
//! request's `st` (IrqSpinlock leaf) -> the workqueue's locks (a wakeup
//! queues the work under the queue head, as Linux's schedule_work from
//! aio_poll_wake). The request keeps a reference to itself while it
//! waits (its completion's reference), so the work and a cancel always
//! find it.

use alloc::sync::{Arc, Weak};

use super::kiocb::{Base, Kiocb, Op};
use crate::io::poll::{
    POLLERR, POLLHUP, PollCaller, PollConsumer, PollOwner, PollQueue, PollReg, PollWakeAction,
};
use crate::sync::IrqSpinlock;
use crate::sync::Mutex;
use crate::sync::waitqueue::WaitQueue;
use crate::task::workqueue::{SYSTEM_WQ, Work};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;

/// [`PollConsumer`] adapter for an AIO `IOCB_CMD_POLL` [`Kiocb`]
/// (Linux `aio_poll_wake`).
struct AioPollConsumer(Weak<Kiocb>);

impl PollConsumer for AioPollConsumer {
    /// A wakeup on the polled file's queue (Linux `aio_poll_wake`), under the
    /// queue's lock, possibly in an interrupt handler.
    fn wake(&self, key: u32) -> PollWakeAction {
        let Some(k) = self.0.upgrade() else {
            return PollWakeAction::Ignore;
        };
        let Op::Poll(p) = k.op() else {
            return PollWakeAction::Ignore;
        };
        // Keyed wakeups: only the events it waits for (Linux key_to_poll)
        if key != 0 && key & p.events == 0 {
            return PollWakeAction::Ignore;
        }
        p.schedule();
        PollWakeAction::Keep
    }
}

/// Sink for `PollTable` during `aio_poll` submission (Linux `aio_poll_queue_proc`):
/// accepts at most one wait queue (a second queue records `EINVAL`).
struct AioPollSink<'a> {
    reg: &'a mut Option<PollReg>,
    consumer: Arc<dyn PollConsumer>,
    /// A second queue (`EINVAL`), or no memory for the entry (`EAGAIN`:
    /// the entry is part of Linux's aio_kiocb, see `aio_poll`).
    error: Option<KernelError>,
}

impl PollQueue for AioPollSink<'_> {
    unsafe fn poll_queue(&mut self, wq: &WaitQueue, owner: PollOwner, key: u32) {
        if self.reg.is_some() {
            self.error = Some(KernelError::InvalidArgument);
            return;
        }
        // SAFETY: this fn's contract
        match unsafe { PollReg::register(wq, self.consumer.clone(), owner, key) } {
            Ok(reg) => *self.reg = Some(reg),
            Err(_) => self.error = Some(KernelError::WouldBlock),
        }
    }
}

/// The work's state (Linux poll_iocb's flags, under the queue lock)
#[derive(Default)]
struct PollSt {
    /// The work is queued or running (Linux work_scheduled)
    scheduled: bool,
    /// A wakeup came while it was (Linux work_need_resched)
    resched: bool,
    /// io_cancel or the context's end (Linux cancelled)
    cancelled: bool,
}

/// A poll request's part (Linux struct poll_iocb)
pub struct PollIocb {
    /// The events waited for, POLLERR and POLLHUP included
    events: u32,
    reg: Mutex<Option<PollReg>>,
    st: IrqSpinlock<PollSt>,
    /// The request while it waits (its completion's reference)
    me: crate::sync::Spinlock<Option<Arc<Kiocb>>>,
    /// The request the work is for, set once it exists (`bind`)
    owner: Arc<spin::Once<Weak<Kiocb>>>,
    work: Arc<IrqSpinlock<Work>>,
}

impl PollIocb {
    /// A poll part for a request not yet made (Linux embeds the work in
    /// the aio_kiocb; here it is allocated first, so that it can fail):
    /// ENOMEM
    fn new(events: u32) -> KernelResult<Self> {
        let owner: Arc<spin::Once<Weak<Kiocb>>> = try_arc(spin::Once::new())?;
        let w = owner.clone();
        let work = try_arc(IrqSpinlock::new(Work::try_new(move || {
            if let Some(k) = w.get().and_then(Weak::upgrade) {
                complete_work(&k);
            }
        })?))?;
        Ok(Self {
            events,
            reg: Mutex::new(None),
            st: IrqSpinlock::new(PollSt::default()),
            me: crate::sync::Spinlock::new(None),
            owner,
            work,
        })
    }

    /// `k` is the request this is the poll part of: before the work
    /// can be queued
    fn bind(&self, k: &Arc<Kiocb>) {
        self.owner.call_once(|| Arc::downgrade(k));
    }

    /// Queue the work, or have it run once more (any context)
    fn schedule(&self) {
        {
            let mut st = self.st.lock();
            if st.scheduled {
                st.resched = true;
                return;
            }
            st.scheduled = true;
        }
        SYSTEM_WQ.queue_work(self.work.clone());
    }

    /// Cancel the waiting request `k` (Linux aio_poll_cancel; it is off
    /// the cancellable list)
    pub fn cancel(&self, _k: &Arc<Kiocb>) {
        self.st.lock().cancelled = true;
        self.schedule();
    }
}

fn poll_of(k: &Kiocb) -> &PollIocb {
    match k.op() {
        Op::Poll(p) => p,
        _ => unreachable!("poll work of a request that is not a poll"),
    }
}

/// The poll work (Linux aio_poll_complete_work): poll again; not ready
/// and not cancelled, wait on (or run once more after a wakeup that
/// came meanwhile); else off the queue and the cancellable list, and
/// complete with the ready events
fn complete_work(k: &Arc<Kiocb>) {
    let p = poll_of(k);
    let cancelled = p.st.lock().cancelled;
    let mask = if cancelled {
        0
    } else {
        u32::from(k.file().poll(None)) & p.events
    };
    let ctx = k.ctx().clone();
    let (me, dropped_reg) = {
        // Sleeps while its submission still registers
        let mut reg = p.reg.lock();
        let mut active = ctx.active_lock();
        // Off its queue already (io_submit stole the entry, ready, just
        // after a wakeup queued this): whoever takes `me` first under
        // `p.reg` completes it, with its own mask
        if mask == 0 && reg.is_some() {
            let mut st = p.st.lock();
            if !st.cancelled {
                if st.resched {
                    st.resched = false;
                    drop(st);
                    drop(active);
                    SYSTEM_WQ.queue_work(p.work.clone());
                } else {
                    st.scheduled = false;
                }
                return;
            }
        }
        if let Some(r) = reg.as_ref() {
            r.unlink();
        }
        let dropped_reg = reg.take();
        if k.on_active() {
            // SAFETY: linked through `active` only on its context's list
            drop(unsafe { active.remove(k) });
        }
        let me = p.me.lock().take();
        (me, dropped_reg)
    };
    drop(dropped_reg);
    finish(me, mask);
}

/// Complete the poll with `mask`, unless already claimed under `p.reg`.
fn finish(me: Option<Arc<Kiocb>>, mask: u32) {
    if let Some(me) = me {
        me.set_res_raw(i64::from(mask));
        me.put_thread();
    }
}

/// IOCB_CMD_POLL of `b` for the events `buf` names (Linux aio_poll):
/// Ok when it completed or waits; an error fails the io_submit
pub fn aio_poll(b: Base, buf: u64, offset: i64, nbytes: u64, rw_flags: i32) -> KernelResult<()> {
    // Unknown events past the 16 bits, and fields poll has no use for
    if u64::from(buf as u16) != buf || offset != 0 || nbytes != 0 || rw_flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // demangle_poll is the identity on x86-64 and arm64
    let events = u32::from(buf as u16 | POLLERR | POLLHUP);
    // The request with its work and wait entry is one allocation in
    // Linux (aio_get_req), whose failure is EAGAIN
    let again = |_| KernelError::WouldBlock;
    let k = Kiocb::new(b, Op::Poll(PollIocb::new(events).map_err(again)?))?;
    let p = poll_of(&k);
    p.bind(&k);
    let consumer: Arc<dyn PollConsumer> = match try_arc(AioPollConsumer(Arc::downgrade(&k))) {
        Ok(c) => c,
        Err(e) => {
            k.abandon();
            return Err(again(e));
        }
    };
    *p.me.lock() = Some(k.clone());
    // Held across the poll (which may sleep) and the decision below: the
    // work, should a wakeup queue it meanwhile, waits for both
    let mut reg_guard = p.reg.lock();
    let (mask, queued, error) = {
        let mut sink = AioPollSink {
            reg: &mut reg_guard,
            consumer,
            error: None,
        };
        let mask = u32::from(PollCaller::new(&mut sink).poll(k.file())) & events;
        (mask, sink.reg.is_some(), sink.error)
    };
    // Linux: EINVAL for a file that registers on no queue and is not
    // ready ("same as no support for IOCB_CMD_POLL"); one whose entry
    // could not be made keeps that error
    let mut err = if queued {
        error
    } else {
        error.or(Some(KernelError::InvalidArgument))
    };
    let mut mask = mask;
    let ctx = k.ctx().clone();
    let mut dropped_reg = None;
    {
        let mut active = ctx.active_lock();
        let mut cancel = false;
        if queued && p.st.lock().scheduled {
            // A wakeup already queued the work: it completes the request
            // (Linux: a failed registration then cancels it)
            cancel = err.is_some();
            err = None;
            mask = 0;
        }
        if mask != 0 || err.is_some() {
            // Ready now, or failed: steal the entry back, done here
            if let Some(r) = reg_guard.as_ref() {
                r.unlink();
            }
            dropped_reg = reg_guard.take();
        } else if cancel {
            // The queued work completes it, cancelled
            p.st.lock().cancelled = true;
        } else if queued {
            // Waiting, its work maybe already queued by a wakeup that
            // found nothing yet: cancellable until it completes (Linux
            // aio_poll: list_add_tail onto active_reqs). The context's
            // end cancels the list only once this io_submit's use of
            // it is gone, so it finds the request there.
            active.push_back(k.clone());
        }
    }
    // Claim `p.me` before releasing `reg_guard` so a concurrently queued
    // `complete_work()` cannot beat a ready submission to `p.me` with mask 0.
    let finish_me = if mask != 0 {
        err = None;
        p.me.lock().take()
    } else if err.is_some() {
        drop(p.me.lock().take());
        None
    } else {
        None
    };
    drop(reg_guard);
    drop(dropped_reg);
    if mask != 0 {
        finish(finish_me, mask);
    }
    if let Some(e) = err {
        // Not issued: no event (Linux iocb_destroy)
        k.abandon();
        return Err(e);
    }
    k.put_thread();
    Ok(())
}
