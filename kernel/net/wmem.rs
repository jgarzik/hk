//! What a socket's skbs in flight are charged to it (Linux
//! sk_wmem_alloc against sk_sndbuf: skb_set_owner_w, sock_wfree,
//! sock_alloc_send_pskb)
//!
//! An skb to send may have an owner, a [`Charge`] in `SkBuff::sk`
//! (Linux skb->sk with its destructor): a reference to the socket and
//! the truesize it was charged, both given back when the skb is freed
//! or orphaned, wherever that is: in a device's transmit completion, in
//! loopback_xmit, on a neighbour's queue. A clone has no owner (Linux
//! skb_clone), and neither has an skb that was received.
//!
//! The count starts at one, the socket's own (Linux
//! SK_WMEM_ALLOC_BIAS): `Sock::free` drops it at release, and whoever
//! brings the count to zero, the release or the last skb, ends the
//! socket (Linux sk_free and sock_wfree calling __sk_free). The memory
//! itself is kept by the `Arc` in each charge.
//!
//! The charge is what the skb's truesize was when it was made; changing
//! `truesize` later does not change it, so it always balances.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::net::skb::SkBuff;
use crate::net::sock::Sock;
use crate::util::error::KernelError;

/// A protocol socket that owns skbs
pub trait SkbSock: Send + Sync {
    fn sk(&self) -> &Sock;

    /// Some of its skbs were freed (Linux sk_write_space called by
    /// sock_wfree: sock_def_write_space). Any context, possibly under a
    /// driver's locks: leaf locks and wakeups only.
    fn wfree(&self) {
        if self.sk().writable() {
            self.sk().write_space();
        }
    }
}

/// One skb's charge (Linux skb->sk, skb->truesize, sock_wfree)
pub struct Charge {
    sk: Arc<dyn SkbSock>,
    truesize: usize,
    /// The queued skb it is a transmit copy of (`SkBuff::fclone`)
    fclone: Option<Arc<()>>,
}

impl Charge {
    pub fn new(sk: Arc<dyn SkbSock>, truesize: usize) -> Self {
        sk.sk().wmem_alloc.fetch_add(truesize, Ordering::Relaxed);
        Self {
            sk,
            truesize,
            fclone: None,
        }
    }

    /// The socket, charged `truesize` for another skb
    pub fn another(&self, truesize: usize) -> Self {
        Self::new(Arc::clone(&self.sk), truesize)
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        // Before `wfree`, which lets a sender that waits for it look
        self.fclone = None;
        // The last byte goes after the wakeup, as Linux sock_wfree
        let sk = self.sk.sk();
        if self.truesize > 1 {
            sk.wmem_alloc.fetch_sub(self.truesize - 1, Ordering::AcqRel);
        }
        self.sk.wfree();
        sk.wmem_put(self.truesize.min(1));
    }
}

impl SkBuff {
    /// Charge it to `sk`, which then owns it (Linux skb_set_owner_w);
    /// a transmit copy then counts as busy until that charge goes
    pub fn set_owner_w(&mut self, sk: Arc<dyn SkbSock>) {
        self.orphan();
        let mut c = Charge::new(sk, self.truesize());
        c.fclone = self.fclone.take();
        self.sk = Some(c);
    }
}

impl Sock {
    /// Bytes of its skbs not freed yet (Linux sk_wmem_alloc_get)
    pub fn wmem(&self) -> usize {
        self.wmem_alloc.load(Ordering::Acquire).saturating_sub(1)
    }

    /// Give back `n` of the count; the last one ends the socket
    fn wmem_put(&self, n: usize) {
        if n != 0 && self.wmem_alloc.fetch_sub(n, Ordering::AcqRel) == n {
            self.inuse_end();
        }
    }

    /// The last reference outside its skbs went (Linux sk_free): the
    /// socket ends now, or with its last skb. Once; later calls do
    /// nothing
    pub fn free(&self) {
        if !self.freed.swap(true, Ordering::AcqRel) {
            self.wmem_put(1);
        }
    }

    /// Half of the buffer is free: pollers may send, and waiting
    /// writers wake (Linux sock_writeable)
    pub fn writable(&self) -> bool {
        self.wmem() < self.sndbuf() as usize / 2
    }

    /// Room for another skb (Linux sk_wmem_alloc_get < sk_sndbuf)
    pub fn wmem_room(&self) -> bool {
        self.wmem() < self.sndbuf() as usize
    }

    /// Wait for room to send another skb (Linux sock_alloc_send_pskb):
    /// the pending error first; EPIPE once sending is shut down; EAGAIN
    /// without waiting or at the end of SO_SNDTIMEO. A sender that
    /// leaves without room has armed the write-space SIGIO
    /// (`send_nospace`)
    pub fn wmem_wait(&self, nonblock: bool) -> Result<(), KernelError> {
        use crate::net::sock::SEND_SHUTDOWN;
        let mut timeo = self.snd_timeo(nonblock);
        let shut = || self.shutdown() & SEND_SHUTDOWN != 0;
        loop {
            if let Some(e) = self.take_err() {
                return Err(e);
            }
            if shut() {
                return Err(KernelError::BrokenPipe);
            }
            if self.wmem_room() {
                return Ok(());
            }
            self.send_nospace(timeo);
            timeo = self.wait(timeo, || self.wmem_room() || shut() || self.has_err())?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page_alloc::Gfp;
    use crate::net::socket::{AF_INET, SOCK_DGRAM};

    struct S(Sock);
    impl SkbSock for S {
        fn sk(&self) -> &Sock {
            &self.0
        }
    }

    fn sock() -> Arc<S> {
        // Without a current task, which a host test has not
        let cred = Arc::new(crate::task::Cred::root());
        Arc::new(S(Sock::with_cred(
            crate::net::netns::init_net_ns(),
            AF_INET,
            SOCK_DGRAM,
            17,
            cred,
        )))
    }

    /// Each owned skb is charged until freed or orphaned; a clone is
    /// not; changing truesize meanwhile keeps the balance
    #[test]
    fn charges_balance() {
        let s = sock();
        let mut a = SkBuff::alloc_tx(100, Gfp::KERNEL).unwrap();
        let mut b = SkBuff::alloc_tx(2000, Gfp::KERNEL).unwrap();
        let (ta, tb) = (a.truesize(), b.truesize());
        a.set_owner_w(s.clone());
        b.set_owner_w(s.clone());
        assert_eq!(s.0.wmem(), ta + tb);
        let c = a.clone_gfp(Gfp::KERNEL).unwrap();
        assert!(c.sk.is_none());
        a.set_truesize(1);
        a.orphan();
        assert_eq!(s.0.wmem(), tb);
        drop((a, c));
        assert_eq!(s.0.wmem(), tb);
        // Charged again: the first charge goes
        b.set_owner_w(s.clone());
        assert_eq!(s.0.wmem(), tb);
        drop(b);
        assert_eq!(s.0.wmem(), 0);
        assert_eq!(Arc::strong_count(&s), 1);
    }

    /// A released socket ends with its last skb, not before
    #[test]
    fn freed_by_the_last_skb() {
        let s = sock();
        assert!(s.0.in_use());
        let mut a = SkBuff::alloc_tx(100, Gfp::KERNEL).unwrap();
        let mut b = SkBuff::alloc_tx(100, Gfp::KERNEL).unwrap();
        a.set_owner_w(s.clone());
        b.set_owner_w(s.clone());
        s.0.free();
        assert!(s.0.in_use());
        drop(a);
        assert!(s.0.in_use());
        drop(b);
        assert!(!s.0.in_use());
        // Without skbs: at once
        let s = sock();
        s.0.free();
        assert!(!s.0.in_use());
        // Again: nothing more is given back
        s.0.free();
        assert_eq!(s.0.wmem(), 0);
    }

    /// Linux sock_alloc_send_pskb: a sender that finds the buffer full
    /// and does not wait sets SOCKWQ_ASYNC_NOSPACE, so that the skb
    /// freed next raises SIGIO (sock_def_write_space)
    #[test]
    fn full_buffer_arms_nospace() {
        let s = sock();
        assert_eq!(s.0.wmem_wait(true), Ok(()));
        assert!(!s.0.nospace());
        let full = Charge::new(s.clone(), s.0.sndbuf() as usize);
        assert_eq!(s.0.wmem_wait(true), Err(KernelError::WouldBlock));
        assert!(s.0.nospace());
        drop(full);
        assert_eq!(s.0.wmem_wait(true), Ok(()));
    }
}
