//! UDP-specific receive memory accounting and peek-sequence state layered over
//! `Sock.rxq` and `Sock.rmem_alloc` (Linux `sk_receive_queue` with
//! `__udp_enqueue_schedule_skb`, `udp_rmem_release`, `__skb_recv_udp`,
//! `__skb_try_recv_from_queue`).
//!
//! A queued datagram is charged its truesize to `Sock.rmem_alloc` (Linux
//! `sk_rmem_alloc`) and to UDP's global count in whole pages ahead of need
//! (`fwd`, Linux `sk_forward_alloc`; `mem`). Reading gives bytes back in
//! batches (`deficit`, Linux `forward_deficit`: released once a quarter of
//! `SO_RCVBUF` is owed or the queue empties) and returns whole pages, keeping
//! under one page forward-allocated until close.
//!
//! ## Locking
//!
//! `UdpRxq.mem` (`LockedCell<UdpRxMem>`) is guarded by its owning `UdpSock`'s
//! `sk.rxq` spinlock (Linux `sk_receive_queue.lock`: a leaf, thread only) —
//! single lock acquisition, zero extra spinlock. `Sock.rmem_alloc` changes only
//! under `sk.rxq`'s lock and is read without it (admission, `/proc`). The
//! global count (`mem`) takes no lock. The socket is woken after the lock is
//! dropped, and skbs taken off are dropped after it too.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::mem;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::dgram::{QueueErr, now};
use crate::net::core::skb::{SkBuff, SkbOwned};
use crate::net::core::sock::{RCV_SHUTDOWN, Sock, sf};
use crate::net::msg::{MSG_DONTWAIT, MSG_PEEK};
use crate::sync::LockedCell;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_gfp;
use crate::util::list::OwnedList;

#[derive(Clone, Copy, Default)]
struct UdpRxMem {
    /// Bytes charged to the global count, not yet to a datagram (Linux
    /// `sk_forward_alloc`).
    fwd: usize,
    /// Bytes read and not yet released (Linux `forward_deficit`).
    deficit: usize,
    /// Datagrams queued so far: a reader waits for it to change when every
    /// queued one is behind its peek offset (Linux
    /// `__skb_wait_for_more_packets`' `last`).
    seq: u64,
}

/// Per-UDP-socket receive memory accounting (`fwd`, `deficit`) and peek
/// sequence counter, stored beside `UdpSock.sk` and always accessed with the
/// owning `UdpSock`'s `&self.sk` (whose `sk.rxq` lock guards `self.mem`).
pub struct UdpRxq {
    mem: LockedCell<UdpRxMem>,
}

impl Default for UdpRxq {
    fn default() -> Self {
        Self {
            mem: LockedCell::new(UdpRxMem::default()),
        }
    }
}

impl UdpRxq {
    /// Queue a datagram onto `sk.rxq` (Linux `__udp_enqueue_schedule_skb`):
    /// dropped when it would pass `SO_RCVBUF` unless the queue is empty
    /// (`RcvBuf`), or when its pages cannot be charged (`NoMem`); drops are
    /// counted on `sk.drops`.
    pub fn enqueue(&self, sk: &Sock, rmem_min: usize, mut skb: SkBuff) -> Result<(), QueueErr> {
        let rmem = sk.rmem();
        let rcvbuf = sk.rcvbuf() as usize;
        let size = skb.truesize();
        if rmem + size > rcvbuf && (rcvbuf > (i32::MAX >> 1) as usize || rmem != 0) {
            sk.drops.fetch_add(1, Ordering::Relaxed);
            return Err(QueueErr::RcvBuf);
        }
        skb.dropcount = if sk.flag(sf::RXQ_OVFL) {
            sk.drops.load(Ordering::Relaxed)
        } else {
            0
        };
        // No device reference in a socket queue (Linux: the cb keeps the ifindex).
        skb.dev = None;
        if skb.tstamp == 0 {
            skb.tstamp = now();
        }
        let Ok(skb) = try_arc_gfp(skb, Gfp::ATOMIC) else {
            sk.drops.fetch_add(1, Ordering::Relaxed);
            return Err(QueueErr::NoMem);
        };
        let mut q = sk.rxq.lock();
        // Re-check SO_RCVBUF under `sk.rxq` so concurrent enqueues cannot both
        // pass the unlocked fast-path check and overflow rcvbuf.
        let rmem = sk.rmem();
        let rcvbuf = sk.rcvbuf() as usize;
        if rmem + size > rcvbuf && (rcvbuf > (i32::MAX >> 1) as usize || rmem != 0) {
            drop(q);
            sk.drops.fetch_add(1, Ordering::Relaxed);
            return Err(QueueErr::RcvBuf);
        }
        // SAFETY: `UdpRxq` is owned by the same `UdpSock` as `sk`, and `q`
        // holds `sk.rxq`'s lock exclusively.
        let mut st = unsafe { self.mem.get(&*q) };
        // Linux udp_rmem_schedule
        if size > st.fwd {
            let amt = mem::pages(size - st.fwd);
            if !mem::raise(amt, rmem, rmem_min) {
                drop(q);
                sk.drops.fetch_add(1, Ordering::Relaxed);
                return Err(QueueErr::NoMem);
            }
            st.fwd += amt * mem::QUANTUM;
        }
        st.fwd -= size;
        st.seq += 1;
        // SAFETY: `q` holds `sk.rxq`'s lock exclusively.
        unsafe { self.mem.set(&mut *q, st) };
        q.push_back(skb);
        sk.rmem_add(size);
        drop(q);
        sk.data_ready();
        Ok(())
    }

    /// Give back `size` bytes read (Linux `udp_rmem_release`): `partial`
    /// batches them until a quarter of `SO_RCVBUF` is owed or the queue is
    /// empty, and keeps under a page forward-allocated.
    fn release(
        &self,
        sk: &Sock,
        q: &mut OwnedList<SkbOwned>,
        rcvbuf: usize,
        size: usize,
        partial: bool,
    ) {
        // SAFETY: caller holds `sk.rxq`'s lock exclusively (`q`).
        let mut st = unsafe { self.mem.get(&*q) };
        let mut size = size;
        if partial {
            st.deficit += size;
            size = st.deficit;
            if size < rcvbuf >> 2 && !q.is_empty() {
                // SAFETY: caller holds `sk.rxq`'s lock exclusively (`q`).
                unsafe { self.mem.set(q, st) };
                return;
            }
        } else {
            size += st.deficit;
        }
        st.deficit = 0;
        let amt = (size + st.fwd - usize::from(partial)) & !(mem::QUANTUM - 1);
        st.fwd = st.fwd + size - amt;
        // SAFETY: caller holds `sk.rxq`'s lock exclusively (`q`).
        unsafe { self.mem.set(q, st) };
        if amt != 0 {
            mem::reduce(amt / mem::QUANTUM);
        }
        if size != 0 {
            sk.rmem_sub(size);
        }
    }

    /// The datagram a read with `flags` gets (Linux
    /// `__skb_try_recv_from_queue`): taken off and released, or with `MSG_PEEK`
    /// a reference left queued, skipping whole datagrams before the peek offset
    /// `off` (a zero-length one once peeked); `off` becomes the offset into the
    /// one returned.
    fn try_recv(&self, sk: &Sock, flags: i32, off: &mut i32) -> Option<Arc<SkBuff>> {
        let mut q = sk.rxq.lock();
        if flags & MSG_PEEK == 0 {
            let skb = q.pop_front()?;
            // Linux udp_skb_destructor
            self.release(sk, &mut q, sk.rcvbuf() as usize, skb.truesize(), true);
            *off = 0;
            return Some(skb);
        }
        let at = *off >= 0;
        let mut o = if at { *off as usize } else { 0 };
        let skb = q.find_arc(|s| {
            if at && o >= s.len() && (o != 0 || s.peeked.load(Ordering::Relaxed)) {
                o -= s.len();
                return false;
            }
            true
        })?;
        if skb.is_empty() {
            skb.peeked.store(true, Ordering::Relaxed);
        }
        *off = o as i32;
        Some(skb)
    }

    fn seq(&self, sk: &Sock) -> u64 {
        let q = sk.rxq.lock();
        // SAFETY: `q` holds `sk.rxq`'s lock.
        unsafe { self.mem.get(&*q).seq }
    }

    /// Wait for a datagram (Linux `__skb_recv_udp`): a pending error first;
    /// non-blocking: `WouldBlock`; blocking after `RCV_SHUTDOWN`: `Ok(None)`;
    /// timeout: `WouldBlock`; signals per `Sock::wait`. With `MSG_PEEK` at an
    /// offset past every queued byte it waits for more.
    pub fn recv(
        &self,
        sk: &Sock,
        flags: i32,
        off: &mut i32,
    ) -> Result<Option<Arc<SkBuff>>, KernelError> {
        let mut timeo = sk.rcv_timeo(flags & MSG_DONTWAIT != 0);
        loop {
            if let Some(e) = sk.take_err() {
                return Err(e);
            }
            let want = *off;
            let last = self.seq(sk);
            if let Some(d) = self.try_recv(sk, flags, off) {
                return Ok(Some(d));
            }
            *off = want;
            if timeo == 0 {
                return Err(KernelError::WouldBlock);
            }
            if sk.shutdown() & RCV_SHUTDOWN != 0 {
                return Ok(None);
            }
            timeo = sk.wait(timeo, || {
                self.seq(sk) != last || sk.has_err() || sk.shutdown() & RCV_SHUTDOWN != 0
            })?;
        }
    }

    /// Purge `sk.rxq` and give back every byte (Linux `udp_destruct_common`:
    /// `udp_rmem_release` with `partial = false`); the skbs are dropped after
    /// the lock. Called at close (`UdpSock::release`), and again on `Drop for
    /// UdpSock` for anything queued after close.
    pub fn clear(&self, sk: &Sock) {
        let empty = OwnedList::new();
        let mut q_guard = sk.rxq.lock();
        let q = core::mem::replace(&mut *q_guard, empty);
        let n: usize = q.iter().map(SkBuff::truesize).sum();
        self.release(sk, &mut q_guard, 0, n, false);
        drop(q_guard);
        drop(q);
    }
}
