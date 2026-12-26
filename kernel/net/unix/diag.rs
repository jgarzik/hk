//! AF_UNIX sockets for NETLINK_SOCK_DIAG (Linux net/unix/diag.c)
//!
//! Sockets are referenced under their bucket's lock, `BATCH` at a time,
//! and shown after it: the peer, the bound inode and a listener's queue
//! are read under the socket's own locks.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::Ordering;

use super::{LISTEN, SUN_PATH, UnixSock, UnixTable, ucb};
use crate::net::netlink::attr::NlBuf;
use crate::net::netlink::sock_diag::{BATCH, Batch, Pos, Reply, SkMemInfo, cookie, emit_batch};
use crate::util::error::KernelError;
use crate::util::pod::IntoBytes;

// `show` bits
const SHOW_NAME: u32 = 0x01;
const SHOW_VFS: u32 = 0x02;
const SHOW_PEER: u32 = 0x04;
const SHOW_ICONS: u32 = 0x08;
const SHOW_RQLEN: u32 = 0x10;
const SHOW_MEMINFO: u32 = 0x20;
const SHOW_UID: u32 = 0x40;

// Attributes
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_VFS: u16 = 1;
const UNIX_DIAG_PEER: u16 = 2;
const UNIX_DIAG_ICONS: u16 = 3;
const UNIX_DIAG_RQLEN: u16 = 4;
const UNIX_DIAG_MEMINFO: u16 = 5;
const UNIX_DIAG_SHUTDOWN: u16 = 6;
const UNIX_DIAG_UID: u16 = 7;

/// struct unix_diag_msg
#[repr(C)]
#[derive(Clone, Copy)]
struct Msg {
    family: u8,
    stype: u8,
    state: u8,
    pad: u8,
    ino: u32,
    cookie: [u32; 2],
}

crate::pod!(Msg {
    family,
    stype,
    state,
    pad,
    ino,
    cookie
});

const _: () = assert!(size_of::<Msg>() == 16);

fn pair(a: u32, b: u32) -> [u8; 8] {
    let mut v = [0; 8];
    v[..4].copy_from_slice(&a.to_ne_bytes());
    v[4..].copy_from_slice(&b.to_ne_bytes());
    v
}

impl UnixSock {
    fn ino(&self) -> u64 {
        self.sk.ino.load(Ordering::Acquire)
    }

    /// Its message with what `show` asks for (Linux sk_diag_fill)
    pub(crate) fn diag_fill(
        &self,
        nb: &mut NlBuf<'_>,
        r: &Reply,
        show: u32,
    ) -> Result<(), KernelError> {
        let hdr = Msg {
            family: super::AF_UNIX as u8,
            stype: self.sk.stype as u8,
            state: self.state(),
            pad: 0,
            ino: self.ino() as u32,
            cookie: cookie(self.ino()),
        };
        let want = |bit| show & bit != 0;
        r.put(nb, hdr.as_bytes(), |nb| {
            if want(SHOW_NAME)
                && let Some(a) = self.addr()
            {
                nb.put(UNIX_DIAG_NAME, &a.name[SUN_PATH..])?;
            }
            if want(SHOW_VFS)
                && let Some((ino, dev)) = self.bound_inode()
            {
                nb.put(UNIX_DIAG_VFS, &pair(ino as u32, dev))?;
            }
            if want(SHOW_PEER)
                && let Some(p) = self.peer()
            {
                nb.put_u32(UNIX_DIAG_PEER, p.ino() as u32)?;
            }
            if want(SHOW_ICONS) && self.state() == LISTEN {
                nb.put(UNIX_DIAG_ICONS, &self.connecting()?)?;
            }
            let (rq, wq) = self.queues();
            if want(SHOW_RQLEN) {
                nb.put(UNIX_DIAG_RQLEN, &pair(rq, wq))?;
            }
            if want(SHOW_MEMINFO) {
                let wmem = self.wmem.load(Ordering::Relaxed);
                let m = SkMemInfo::of(&self.sk, 0, wmem);
                nb.put(UNIX_DIAG_MEMINFO, m.as_bytes())?;
            }
            nb.put(UNIX_DIAG_SHUTDOWN, &[self.sk.shutdown()])?;
            if want(SHOW_UID) {
                nb.put_u32(UNIX_DIAG_UID, self.sk.cred.fsuid.raw())?;
            }
            Ok(())
        })
    }

    /// The inode and device a filesystem name binds
    fn bound_inode(&self) -> Option<(u64, u32)> {
        let p = self.path.lock().clone()?;
        let i = p.dentry.get_inode()?;
        Some((i.ino, i.superblock().map_or(0, |sb| sb.dev().encode())))
    }

    /// Linux sk_diag_show_rqlen: a listener's queue and its limit, else
    /// the bytes to read and those sent and not yet read
    fn queues(&self) -> (u32, u32) {
        if self.state() == LISTEN {
            let max = self.backlog.load(Ordering::Relaxed);
            return (self.rq.len() as u32, max);
        }
        let wmem = self.wmem.load(Ordering::Relaxed);
        (self.inq_len().unwrap_or(0) as u32, wmem as u32)
    }

    /// The inode numbers of the sockets waiting to be accepted (Linux
    /// sk_diag_dump_icons): the embryos referenced under the queue's
    /// lock into room made before it, their peers asked after it
    fn connecting(&self) -> Result<Vec<u8>, KernelError> {
        let mut v: Vec<Arc<UnixSock>> = Vec::new();
        loop {
            let n = self.rq.len();
            v.try_reserve(n).map_err(|_| KernelError::OutOfMemory)?;
            let q = self.rq.lock();
            if q.len() > v.capacity() {
                continue;
            }
            v.extend(q.iter().filter_map(|skb| ucb(skb).embryo.clone()));
            break;
        }
        let ino = |s: &Arc<UnixSock>| s.peer().map_or(0, |p| p.ino() as u32);
        Ok(v.iter().flat_map(|s| ino(s).to_ne_bytes()).collect())
    }
}

impl UnixTable {
    /// Walk the sockets in `states` from `pos` on, until `emit` returns
    /// false (Linux unix_diag_dump)
    pub(crate) fn walk_diag(
        &self,
        pos: &mut Pos,
        states: u32,
        emit: &mut dyn FnMut(&Arc<UnixSock>) -> bool,
    ) {
        while let Some(bucket) = self.buckets.get(pos.slot) {
            crate::task::sched::cond_resched();
            let mut b = Batch::<Arc<UnixSock>>::default();
            let mut n = 0;
            let mut passed = pos.num;
            for (num, e) in bucket.lock().iter().enumerate().skip(pos.num) {
                passed = num + 1;
                let s = e.get();
                if s.ino() == 0 || states & 1 << s.state() == 0 {
                    continue;
                }
                if let Some(s) = e.upgrade() {
                    b[n] = Some((num, s));
                    n += 1;
                }
                if n == BATCH {
                    break;
                }
            }
            if let Some(num) = emit_batch(b, emit) {
                pos.num = num;
                return;
            }
            pos.num = passed;
            if n < BATCH {
                pos.next_slot();
            }
        }
    }

    /// Linux unix_lookup_by_ino
    pub(crate) fn by_ino(&self, ino: u64) -> Option<Arc<UnixSock>> {
        self.buckets.iter().find_map(|b| {
            let b = b.lock();
            b.iter().find(|e| e.get().ino() == ino)?.upgrade()
        })
    }
}
