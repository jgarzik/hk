//! TCP small queues (Linux tcp_small_queue_check, tcp_wfree,
//! tcp_tsq_workfn): a socket keeps little in the queues of this host,
//! and goes on sending as what it has there is freed
//!
//! The sender under the socket lock finds too much of its own queued
//! ([`cb::Link::queued`]), sets THROTTLED and looks again; whoever frees
//! one of its skbs lowers the charge and then looks at THROTTLED, with a
//! full barrier on each side, so one of them sees the other. The freeing
//! side may be in any context and under any lock, so it only puts the
//! socket on its CPU's list, whose NAPI then sends from `softnet/N`
//! (Linux a BH work; before 6.9 a tasklet).
//!
//! Linux leaves the socket alone while ksoftirqd runs and more of its
//! skbs are out, as a sign of stress. Here softnet always runs in a
//! thread, which says nothing about load.

use alloc::sync::Arc;
use core::sync::atomic::{Ordering, fence};

use super::{TcpSock, deferred};
use crate::net::core::dev::{Napi, NapiPoll, napi_complete_done, napi_schedule, softnet_napi};
use crate::sync::IrqSpinlock;
use crate::util::kalloc::arc_nofail;
use crate::util::list::ArcList;
use spin::Once;

/// The sender stopped for want of room (Linux TSQ_THROTTLED)
const THROTTLED: u32 = 1;
/// On a CPU's list, until just before it is run (Linux TSQ_QUEUED)
const QUEUED: u32 = 2;

crate::adapter!(TsqLink, TcpSock, tsq_link);

/// A CPU's sockets to send from (Linux struct tsq_work)
struct Tsq {
    /// Each holds a reference; whoever set its QUEUED linked it
    list: IrqSpinlock<ArcList<TsqLink>>,
    napi: Once<Arc<Napi>>,
}

crate::percpu! {
    static TSQ: Tsq = Tsq {
        list: IrqSpinlock::new(ArcList::new()),
        napi: Once::new(),
    };
}

/// Linux tcp_tsq_work_init
pub fn init() {
    for cpu in 0..crate::cpu::nr_cpu_ids() {
        TSQ.get(cpu)
            .napi
            .call_once(|| softnet_napi(arc_nofail(Run(cpu))));
    }
}

/// Runs a CPU's list (Linux tcp_tsq_workfn)
struct Run(u32);

impl NapiPoll for Run {
    fn poll(&self, napi: &Napi, budget: usize) -> usize {
        let q = TSQ.get(self.0);
        for n in 0..budget {
            let Some(sk) = q.list.lock().pop_front() else {
                napi_complete_done(napi, n);
                return n;
            };
            sk.tsq_flags.fetch_and(!QUEUED, Ordering::SeqCst);
            sk.tsq_run();
        }
        budget
    }
}

impl TcpSock {
    /// The sender stops until some of its skbs are freed; false if it
    /// had already
    pub(super) fn tsq_throttle(&self) -> bool {
        let old = self.tsq_flags.fetch_or(THROTTLED, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        old & THROTTLED == 0
    }

    /// Some of its skbs were freed (Linux tcp_wfree)
    pub(super) fn tsq_wfree(&self) {
        fence(Ordering::SeqCst);
        let take = |f: u32| (f & (THROTTLED | QUEUED) == THROTTLED).then_some(QUEUED);
        let (set, seen) = (Ordering::SeqCst, Ordering::Acquire);
        if self.tsq_flags.try_update(set, seen, take).is_err() {
            return;
        }
        let q = TSQ.this();
        q.list.lock().push_back(self.arc());
        if let Some(n) = q.napi.get() {
            napi_schedule(n);
        }
    }

    /// Send what waited, or leave it to the socket's owner (Linux
    /// tcp_tsq_handler)
    fn tsq_run(&self) {
        let mut b = self.lock.bh_lock();
        match self.bh_get(&mut b) {
            Some(g) => {
                let mut out = self.out();
                g.cb.tsq_write(crate::time::monotonic_ms(), &mut out);
                self.finish(g, &mut out);
            }
            None => b.defer(deferred::TSQ),
        }
    }
}
