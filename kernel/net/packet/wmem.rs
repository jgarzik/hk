//! What a packet socket's frames in flight are charged (Linux
//! sk_wmem_alloc against sk_sndbuf: sock_alloc_send_pskb, sock_wfree)

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::PacketSock;
use crate::net::skb::{SkBuff, SkbDestructor};
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

/// One sent frame's charge, given back when its skb is freed or
/// orphaned (Linux skb_set_owner_w, sock_wfree)
pub struct Charge {
    pub sk: Arc<PacketSock>,
    truesize: usize,
}

impl SkbDestructor for Charge {}

impl Drop for Charge {
    /// Linux sock_wfree, sock_def_write_space: writers wake once half
    /// of the buffer is free
    fn drop(&mut self) {
        self.sk.wmem.fetch_sub(self.truesize, Ordering::AcqRel);
        if self.sk.writable() {
            self.sk.sk.write_space();
        }
    }
}

impl PacketSock {
    /// Linux sock_writeable
    pub(super) fn writable(&self) -> bool {
        self.wmem.load(Ordering::Acquire) < self.sk.sndbuf() as usize / 2
    }

    /// Room for another frame (Linux sk_wmem_alloc_get < sk_sndbuf)
    pub(super) fn wmem_room(&self) -> bool {
        self.wmem.load(Ordering::Acquire) < self.sk.sndbuf() as usize
    }

    /// Wait for room (Linux sock_alloc_send_pskb: the pending error
    /// first; EAGAIN without waiting or at the end of SO_SNDTIMEO)
    pub(super) fn wmem_wait(&self, nonblock: bool) -> Result<(), KernelError> {
        let mut timeo = self.sk.snd_timeo(nonblock);
        loop {
            if let Some(e) = self.sk.take_err() {
                return Err(e);
            }
            if self.wmem_room() {
                return Ok(());
            }
            timeo = self
                .sk
                .wait(timeo, || self.wmem_room() || self.sk.has_err())?;
        }
    }

    /// Charge `skb` to the socket
    pub(super) fn charge(&self, skb: &SkBuff) -> Result<Charge, KernelError> {
        let sk = self
            .me
            .get()
            .and_then(alloc::sync::Weak::upgrade)
            .ok_or(KernelError::NoBufferSpace)?;
        let truesize = skb.truesize();
        self.wmem.fetch_add(truesize, Ordering::AcqRel);
        Ok(Charge { sk, truesize })
    }

    /// Linux skb_set_owner_w
    pub(super) fn own(&self, skb: &mut SkBuff) -> Result<(), KernelError> {
        let c: Box<Charge> = try_box(self.charge(skb)?).map_err(|_| KernelError::NoBufferSpace)?;
        skb.destructor = Some(c);
        Ok(())
    }
}
