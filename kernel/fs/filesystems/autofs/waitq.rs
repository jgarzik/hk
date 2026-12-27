//! Autofs v5 daemon wait-queue packets and catatonic transitions (Linux
//! `fs/autofs/waitq.c`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::task::current::{current_pid, current_tid, with_current_cred};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::pod::IntoBytes;

use super::AutofsSbInfo;

pub(super) const AUTOFS_PTYPE_MISSING_INDIRECT: i32 = 3;
pub(super) const AUTOFS_PTYPE_EXPIRE_INDIRECT: i32 = 4;
pub(super) const AUTOFS_PTYPE_MISSING_DIRECT: i32 = 5;
pub(super) const AUTOFS_PTYPE_EXPIRE_DIRECT: i32 = 6;

/// Linux `struct autofs_v5_packet` (304 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
struct AutofsV5Packet {
    proto_version: i32,
    ptype: i32,
    wait_queue_token: u32,
    dev: u32,
    ino: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    tgid: u32,
    len: u32,
    name: [u8; 256],
    _pad: u32,
}
crate::pod!(AutofsV5Packet {
    proto_version,
    ptype,
    wait_queue_token,
    dev,
    ino,
    uid,
    gid,
    pid,
    tgid,
    len,
    name,
    _pad
});

const _: () = assert!(core::mem::size_of::<AutofsV5Packet>() == 304);

pub(super) struct AutofsWaiter {
    token: u32,
    name: Vec<u8>,
    ptype: i32,
    done: AtomicBool,
    status: AtomicI32,
}

impl AutofsSbInfo {
    pub(super) fn set_catatonic(&self) {
        // Lock order: `state -> pipe`, keeping `catatonic` and `pipe`
        // consistent with `AUTOFS_DEV_IOCTL_SETPIPEFD` and dropping the
        // old `FileRef` after unlocking.
        let (waiters, old_pipe) = {
            let mut st = self.state.lock();
            self.catatonic.store(true, Ordering::Release);
            let old_pipe = self.pipe.lock().take();
            (core::mem::take(&mut st.waiters), old_pipe)
        };
        drop(old_pipe);
        for w in waiters {
            w.status
                .store(-KernelError::NotFound.errno(), Ordering::Release);
            w.done.store(true, Ordering::Release);
        }
        self.wq.wake_all();
    }

    pub(super) fn complete_waiter(&self, token: u32, status: i32) -> Result<(), KernelError> {
        let found = {
            let mut st = self.state.lock();
            st.waiters
                .iter()
                .position(|w| w.token == token)
                .map(|pos| st.waiters.remove(pos))
        };
        let Some(w) = found else {
            return Err(KernelError::NotFound);
        };
        w.status.store(status, Ordering::Release);
        w.done.store(true, Ordering::Release);
        self.wq.wake_all();
        Ok(())
    }

    fn send_packet(&self, pkt: &AutofsV5Packet) -> Result<(), KernelError> {
        let pipe = self.pipe.lock().clone();
        let Some(pipe) = pipe else {
            return Err(KernelError::NotFound);
        };
        let bytes = pkt.as_bytes();
        match pipe.write(bytes) {
            Ok(n) if n == bytes.len() => Ok(()),
            Ok(_) | Err(_) => {
                // Broken pipe: transition mount to catatonic (Linux autofs_catatonic_mode).
                self.set_catatonic();
                Err(KernelError::NotFound)
            }
        }
    }

    pub(super) fn wait_for_daemon(
        &self,
        name: &[u8],
        ptype: i32,
        ino: u64,
    ) -> Result<(), KernelError> {
        if name.len() > 255 {
            return Err(KernelError::NameTooLong);
        }
        let (uid, gid) = with_current_cred(|c| (c.uid.raw(), c.gid.raw()));
        let pid = current_tid() as u32;
        let tgid = current_pid() as u32;

        let (waiter, should_send, version) = {
            let mut st = self.state.lock();
            if self.catatonic.load(Ordering::Acquire) {
                return Err(KernelError::NotFound);
            }
            if let Some(existing) = st
                .waiters
                .iter()
                .find(|w| w.ptype == ptype && w.name.as_slice() == name)
            {
                (existing.clone(), false, st.version)
            } else {
                let tok = st.next_token;
                st.next_token = st.next_token.wrapping_add(1).max(1);
                let mut nbuf = Vec::new();
                nbuf.try_reserve_exact(name.len())
                    .map_err(|_| KernelError::OutOfMemory)?;
                nbuf.extend_from_slice(name);
                let w = try_arc(AutofsWaiter {
                    token: tok,
                    name: nbuf,
                    ptype,
                    done: AtomicBool::new(false),
                    status: AtomicI32::new(0),
                })?;
                st.waiters
                    .try_reserve(1)
                    .map_err(|_| KernelError::OutOfMemory)?;
                st.waiters.push(w.clone());
                (w, true, st.version)
            }
        };

        if should_send {
            let mut pkt = AutofsV5Packet {
                proto_version: version as i32,
                ptype,
                wait_queue_token: waiter.token,
                dev: self.dev_user,
                ino,
                uid,
                gid,
                pid,
                tgid,
                len: name.len() as u32,
                name: [0; 256],
                _pad: 0,
            };
            pkt.name[..name.len()].copy_from_slice(name);
            if let Err(e) = self.send_packet(&pkt) {
                let _ = self.complete_waiter(waiter.token, -e.errno());
                return Err(e);
            }
        }

        self.wq
            .wait_event_killable(|| waiter.done.load(Ordering::Acquire))?;

        let st = waiter.status.load(Ordering::Acquire);
        if st == 0 {
            Ok(())
        } else {
            let err = st.saturating_neg();
            // Reject kernel-internal ERESTART* codes (>= 512) from a daemon.
            let ke = (err < 512)
                .then(|| KernelError::from_errno(err))
                .flatten()
                .unwrap_or(KernelError::NotFound);
            Err(ke)
        }
    }
}
