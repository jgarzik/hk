//! System V Message Queue Implementation
//!
//! Provides message queues for inter-process communication with support for:
//! - Multiple message types for selective receiving
//! - Blocking send/receive with optional timeout
//! - Per-queue byte limits

use crate::util::kalloc::{try_arc, try_box};
use crate::util::list::{BoxList, Link};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::ipc::util::{
    IPC_PERM_READ, IPC_PERM_WRITE, IpcObject, IpcOps, KernIpcPerm, StatKind, ipc_checkperm, ipcget,
};
use crate::ipc::{
    IPC_64, IPC_INFO, IPC_NOWAIT, IPC_RMID, IPC_SET, IPC_STAT, IpcNamespace, Msqid64Ds,
    current_ipc_ns,
};
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::pid::{Pid, current_tgid_pid};
use crate::task::{Cred, Gid, Uid};
use crate::time::realtime_secs;
use crate::uaccess::{UserPtr, copy_from_user, copy_to_user};
use crate::util::error::{KernelError, KernelResult};

// Message Queue Constants

/// Don't truncate message if too big
const MSG_NOERROR: i32 = 0o10000;
/// Receive any message except specified type
const MSG_EXCEPT: i32 = 0o20000;
/// Non-destructive copy of message by index (Linux `CONFIG_CHECKPOINT_RESTORE`)
const MSG_COPY: i32 = 0o40000;

/// msgctl commands
const MSG_STAT: i32 = 11;
const MSG_INFO: i32 = 12;
const MSG_STAT_ANY: i32 = 13;

/// Linux `MSGSSZ` (message segment size, legacy info field)
const MSGSSZ: i32 = 16;
/// Linux `MSGSEG` (maximum number of segments, clamped to `u16::MAX`)
const MSGSEG: u16 = u16::MAX;

/// Message queue limits and usage summary (Linux `struct msginfo` for
/// `IPC_INFO` / `MSG_INFO`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct MsgInfo {
    msgpool: i32,
    msgmap: i32,
    msgmax: i32,
    msgmnb: i32,
    msgmni: i32,
    msgssz: i32,
    msgtql: i32,
    msgseg: u16,
    /// Explicit trailing padding (struct alignment is 4; implicit in C ABI)
    __pad: u16,
}
crate::pod!(MsgInfo {
    msgpool,
    msgmap,
    msgmax,
    msgmnb,
    msgmni,
    msgssz,
    msgtql,
    msgseg,
    __pad
});
const _: () = assert!(core::mem::size_of::<MsgInfo>() == 32);

// Message Structures

/// A single message (Linux struct msg_msg), on its queue's list
struct MsgMsg {
    link: Link,
    /// Message type (must be > 0)
    mtype: i64,
    /// Message data
    mtext: Vec<u8>,
}

crate::adapter!(MsgA, MsgMsg, link);

/// Which messages msgrcv takes (Linux convert_mode / testmsg)
#[derive(Clone, Copy)]
enum Search {
    Any,
    Equal(i64),
    NotEqual(i64),
    LessEqual(i64),
}

impl Search {
    fn new(msgtyp: i64, msgflg: i32) -> Self {
        match msgtyp {
            0 => Search::Any,
            // LONG_MIN has no negation: Linux takes LONG_MAX
            t if t < 0 => Search::LessEqual(t.checked_neg().unwrap_or(i64::MAX)),
            t if msgflg & MSG_EXCEPT != 0 => Search::NotEqual(t),
            t => Search::Equal(t),
        }
    }

    fn test(self, mtype: i64) -> bool {
        match self {
            Search::Any => true,
            Search::Equal(t) => mtype == t,
            Search::NotEqual(t) => mtype != t,
            Search::LessEqual(t) => mtype <= t,
        }
    }
}

/// Everything msgsnd, msgrcv and msgctl read or change, under one lock
/// (Linux: the msq lock, ipc_lock_object(&msq->q_perm))
#[derive(Default)]
pub struct MsgState {
    /// Message list (Linux q_messages); each message is allocated
    /// before the lock is taken
    list: BoxList<MsgA>,
    /// Current bytes in queue
    cbytes: u64,
    /// Current number of messages
    qnum: u64,
    /// Maximum bytes allowed
    qbytes: u64,
    /// Last msgsnd time
    stime: i64,
    /// Last msgrcv time
    rtime: i64,
    /// Last sender thread-group `Pid` (Linux `msg_lspid`: `struct pid *`)
    lspid: Option<Arc<Pid>>,
    /// Last receiver thread-group `Pid` (Linux `msg_lrpid`: `struct pid *`)
    lrpid: Option<Arc<Pid>>,
}

/// Message queue
pub struct MsgQueue {
    /// IPC permissions and ID
    pub perm: KernIpcPerm,
    /// The messages, counters, limit, times and pids
    q: Spinlock<MsgState>,
    /// Wait queue for blocked operations
    pub waitq: WaitQueue,
}

impl MsgQueue {
    /// Create a new message queue
    pub fn new(key: i32, mode: u16, ns: Arc<IpcNamespace>, cred: &Cred) -> KernelResult<Arc<Self>> {
        try_arc(Self {
            perm: KernIpcPerm::new(key, mode, cred),
            q: Spinlock::new(MsgState {
                qbytes: u64::from(ns.msg_ctlmnb),
                ..Default::default()
            }),
            waitq: WaitQueue::new(),
        })
    }

    /// A message matching `search` is queued
    fn has_msg(&self, search: Search) -> bool {
        self.q.lock().list.iter().any(|m| search.test(m.mtype))
    }

    /// Dequeue the message matching `search` (the first, or for
    /// LessEqual the first of the lowest type) if it fits in `msgsz`
    /// bytes or may be truncated (Linux find_msg); E2BIG leaves it queued.
    /// The receiver's pid and the time are recorded with it.
    fn take_msg(
        &self,
        search: Search,
        msgsz: usize,
        noerror: bool,
        pid: Option<&Arc<Pid>>,
    ) -> KernelResult<Option<Box<MsgMsg>>> {
        let (msg, old_pid) = {
            let mut q = self.q.lock();
            if self.perm.is_deleted() {
                return Err(KernelError::IdentifierRemoved);
            }
            let mut found = q.list.iter().filter(|m| search.test(m.mtype));
            // min_by_key keeps the first of equal keys
            let m = match search {
                Search::LessEqual(_) => found.min_by_key(|m| m.mtype),
                _ => found.next(),
            };
            let Some(m) = m else {
                return Ok(None);
            };
            if m.mtext.len() > msgsz && !noerror {
                return Err(KernelError::ArgListTooLong);
            }
            let m: *const MsgMsg = m;
            // SAFETY: found on the queue's list
            let msg = unsafe { q.list.remove(&*m) };
            self.account(&mut q, -(msg.mtext.len() as i64));
            q.rtime = realtime_secs();
            let old_pid = core::mem::replace(&mut q.lrpid, pid.cloned());
            (msg, old_pid)
        };
        drop(old_pid);
        Ok(Some(msg))
    }

    /// Queue `msg` if it fits (Linux do_msgsnd under the queue lock): the
    /// limit and removal are checked, the counters kept and the sender's
    /// pid and time recorded with the queue locked, so concurrent senders
    /// never pass qbytes and a removed queue takes nothing. A message that
    /// does not fit comes back. It was allocated before the lock (Linux
    /// load_msg before ipc_lock_object): queueing allocates nothing.
    fn try_send(
        &self,
        msg: Box<MsgMsg>,
        pid: Option<&Arc<Pid>>,
    ) -> KernelResult<Option<Box<MsgMsg>>> {
        let old_pid = {
            let mut q = self.q.lock();
            if self.perm.is_deleted() {
                return Err(KernelError::IdentifierRemoved);
            }
            if !Self::fits(&q, msg.mtext.len()) {
                return Ok(Some(msg));
            }
            let len = msg.mtext.len() as i64;
            q.list.push_back(msg);
            self.account(&mut q, len);
            q.stime = realtime_secs();
            core::mem::replace(&mut q.lspid, pid.cloned())
        };
        drop(old_pid);
        Ok(None)
    }

    /// A message of `len` bytes fits (Linux msg_fits_inqueue): qbytes
    /// bounds the bytes and also the number of messages
    fn fits(q: &MsgState, len: usize) -> bool {
        q.cbytes
            .checked_add(len as u64)
            .is_some_and(|n| n <= q.qbytes)
            && q.qnum < q.qbytes
    }

    /// One message of `bytes` added (> 0) or removed (< 0): update the
    /// queue's counters under its lock.
    fn account(&self, q: &mut MsgState, bytes: i64) {
        let n = bytes.unsigned_abs();
        if bytes >= 0 {
            q.cbytes += n;
            q.qnum += 1;
        } else {
            q.cbytes -= n;
            q.qnum -= 1;
        }
    }

    /// Fill msqid64_ds structure for IPC_STAT: one snapshot under `q` -> `perm.lock`
    /// (Linux msgctl_stat)
    fn fill_msqid64_ds(&self, ds: &mut Msqid64Ds) {
        let q = self.q.lock();
        ds.msg_ctime = self.perm.fill_ipc64_perm(&mut ds.msg_perm);
        ds.msg_stime = q.stime;
        ds.msg_rtime = q.rtime;
        ds.msg_cbytes = q.cbytes;
        ds.msg_qnum = q.qnum;
        ds.msg_qbytes = q.qbytes;
        // In the caller's namespace (Linux msg: pid_vnr, lock-free)
        ds.msg_lspid = q.lspid.as_deref().map_or(0, Pid::vnr) as i32;
        ds.msg_lrpid = q.lrpid.as_deref().map_or(0, Pid::vnr) as i32;
        drop(q);
        ds.__unused4 = 0;
        ds.__unused5 = 0;
    }
}

impl IpcObject for MsgQueue {
    fn perm(&self) -> &KernIpcPerm {
        &self.perm
    }

    /// Linux freeque: the messages are taken off under the lock and
    /// freed after it
    fn destroy(&self) {
        // Marked deleted before this: after the lock no sender adds more
        let msgs = {
            let mut q = self.q.lock();
            let msgs = core::mem::take(&mut q.list);
            for m in msgs.iter() {
                self.account(&mut q, -(m.mtext.len() as i64));
            }
            msgs
        };
        drop(msgs);
        self.waitq.wake_all();
    }
}

// Syscalls

/// msgget - get message queue
pub fn sys_msgget(key: i32, msgflg: i32) -> KernelResult<i32> {
    let ns = current_ipc_ns();
    let ns_clone = ns.clone();

    let ops = IpcOps {
        new: move |k, mode, cred| MsgQueue::new(k, mode, ns_clone.clone(), cred),
        more_checks: |_: &MsgQueue| Ok(()),
        added: |_: &MsgQueue| {},
    };
    crate::task::with_current_cred(|cred| {
        ipcget(ns.msg_ids(), key, msgflg, ns.msg_ctlmni, cred, ops)
    })
}

/// msgsnd - send message: `msgp` points to a msgbuf (mtype, then
/// `msgsz` bytes of mtext)
pub fn sys_msgsnd(msqid: i32, msgp: UserPtr<i64>, msgsz: usize, msgflg: i32) -> KernelResult<()> {
    let ns = current_ipc_ns();

    // Linux do_msgsnd: a size past msgmax or negative as a long, or a
    // negative id, is EINVAL
    if msgsz > ns.msg_ctlmax as usize || (msgsz as i64) < 0 || msqid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Read message type
    let mtype = msgp.read()?;

    if mtype <= 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Read message data
    let mut mtext = crate::util::kmem::try_vec(msgsz, 0u8)?;
    if msgsz > 0 {
        let data_ptr = msgp.addr() + 8; // Skip mtype (i64 = 8 bytes)
        copy_from_user(&mut mtext, data_ptr, msgsz)?;
    }

    let msg = try_box(MsgMsg {
        link: Link::new(),
        mtype,
        mtext,
    })?;

    // Find queue and check write permission
    let queue = crate::task::with_current_cred(|cred| {
        ns.msg_ids()
            .obtain_check(msqid, |p| ipc_checkperm(p, IPC_PERM_WRITE, cred))
    })?;

    let nowait = msgflg & IPC_NOWAIT != 0;
    let pid = current_tgid_pid();

    let mut msg = msg;
    while let Some(back) = queue.try_send(msg, pid.as_ref())? {
        msg = back;
        if nowait {
            return Err(KernelError::WouldBlock);
        }
        // Sleep until space or removal; a signal ends the call
        // (System V IPC is never restarted after a handler)
        let room = || MsgQueue::fits(&queue.q.lock(), msgsz) || queue.perm.is_deleted();
        queue
            .waitq
            .wait_event_interruptible(room)
            .map_err(|_| KernelError::RestartNoHand)?;
        // Check removal before rechecking permissions (Linux do_msgsnd: EIDRM
        // takes precedence over EACCES if the queue was removed while sleeping).
        if queue.perm.is_deleted() {
            return Err(KernelError::IdentifierRemoved);
        }
        // Permissions may have changed while it slept (Linux rechecks)
        crate::task::with_current_cred(|cred| ipc_checkperm(&queue.perm, IPC_PERM_WRITE, cred))?;
    }
    // Wake any waiting receivers
    queue.waitq.wake_all();
    Ok(())
}

/// msgrcv - receive message: `msgp` points to a msgbuf (mtype, then
/// room for `msgsz` bytes of mtext)
pub fn sys_msgrcv(
    msqid: i32,
    msgp: UserPtr<i64>,
    msgsz: usize,
    msgtyp: i64,
    msgflg: i32,
) -> KernelResult<usize> {
    // Linux do_msgrcv: a negative id or size (as a long) is EINVAL
    if msqid < 0 || (msgsz as i64) < 0 {
        return Err(KernelError::InvalidArgument);
    }
    // Linux do_msgrcv: MSG_COPY requires IPC_NOWAIT and forbids MSG_EXCEPT.
    if msgflg & MSG_COPY != 0 {
        if msgflg & IPC_NOWAIT == 0 || msgflg & MSG_EXCEPT != 0 {
            return Err(KernelError::InvalidArgument);
        }
        return Err(KernelError::NotImplemented);
    }
    let ns = current_ipc_ns();

    // Find queue and check read permission
    let queue = crate::task::with_current_cred(|cred| {
        ns.msg_ids()
            .obtain_check(msqid, |p| ipc_checkperm(p, IPC_PERM_READ, cred))
    })?;

    let nowait = msgflg & IPC_NOWAIT != 0;
    let noerror = msgflg & MSG_NOERROR != 0;
    let pid = current_tgid_pid();

    let search = Search::new(msgtyp, msgflg);
    loop {
        if let Some(msg) = queue.take_msg(search, msgsz, noerror, pid.as_ref())? {
            // Wake waiting senders immediately once queue space is freed,
            // before usercopy (which may EFAULT and return early).
            queue.waitq.wake_all();

            // Copy to user
            msgp.write(&msg.mtype)?;

            let copy_len = core::cmp::min(msg.mtext.len(), msgsz);
            if copy_len > 0 {
                let data_ptr = msgp.addr() + 8;
                copy_to_user(data_ptr, &msg.mtext[..copy_len])?;
            }

            return Ok(copy_len);
        }

        // No matching message
        if nowait {
            return Err(KernelError::NoMessage);
        }

        // Sleep until a matching message arrives or the queue is removed
        queue
            .waitq
            .wait_event_interruptible(|| queue.has_msg(search) || queue.perm.is_deleted())
            .map_err(|_| KernelError::RestartNoHand)?;

        // Check if queue was removed
        if queue.perm.is_deleted() {
            return Err(KernelError::IdentifierRemoved);
        }
        // Permissions may have changed while it slept (Linux rechecks)
        crate::task::with_current_cred(|cred| ipc_checkperm(&queue.perm, IPC_PERM_READ, cred))?;
    }
}

/// Sum total queued messages and queued bytes across all message queues in `ns`
/// (Linux `ns->msg_hdrs` and `ns->msg_bytes` for `MSG_INFO`).
fn msg_totals(ns: &IpcNamespace) -> (i32, i32) {
    let mut hdrs: u64 = 0;
    let mut bytes: u64 = 0;
    ns.msg_ids().for_each(|mq, _| {
        let q = mq.q.lock();
        hdrs = hdrs.saturating_add(q.qnum);
        bytes = bytes.saturating_add(q.cbytes);
    });
    (
        i32::try_from(hdrs).unwrap_or(i32::MAX),
        i32::try_from(bytes).unwrap_or(i32::MAX),
    )
}

/// msgctl - message queue control
pub fn sys_msgctl(msqid: i32, cmd: i32, buf: UserPtr<Msqid64Ds>) -> KernelResult<i32> {
    let ns = current_ipc_ns();
    crate::task::with_current_cred(|cred| msgctl_in(&ns, msqid, cmd, buf, cred))
}

/// Core `msgctl` implementation taking explicit namespace and credentials.
fn msgctl_in(
    ns: &IpcNamespace,
    msqid: i32,
    cmd: i32,
    buf: UserPtr<Msqid64Ds>,
    cred: &Cred,
) -> KernelResult<i32> {
    let cmd_only = cmd & !IPC_64;

    match cmd_only {
        IPC_STAT | MSG_STAT | MSG_STAT_ANY => {
            let kind = match cmd_only {
                IPC_STAT => StatKind::Id,
                MSG_STAT => StatKind::Index,
                MSG_STAT_ANY => StatKind::IndexAny,
                _ => unreachable!(),
            };
            let (queue, ret) = ns.msg_ids().stat_object(msqid, kind, cred)?;

            let mut ds = Msqid64Ds::default();
            queue.fill_msqid64_ds(&mut ds);
            buf.write(&ds)?;

            Ok(ret)
        }

        IPC_INFO | MSG_INFO => {
            let ids = ns.msg_ids();
            let (msgpool, msgmap, msgtql) = if cmd_only == MSG_INFO {
                let (hdrs, bytes) = msg_totals(ns);
                (ids.in_use() as i32, hdrs, bytes)
            } else {
                let pool = (u64::from(ns.msg_ctlmni) * u64::from(ns.msg_ctlmnb)) / 1024;
                let mnb = ns.msg_ctlmnb as i32;
                (i32::try_from(pool).unwrap_or(i32::MAX), mnb, mnb)
            };
            let info = MsgInfo {
                msgpool,
                msgmap,
                msgmax: ns.msg_ctlmax as i32,
                msgmnb: ns.msg_ctlmnb as i32,
                msgmni: ns.msg_ctlmni as i32,
                msgssz: MSGSSZ,
                msgtql,
                msgseg: MSGSEG,
                __pad: 0,
            };
            let max_id = ids.max_id();
            buf.cast::<MsgInfo>().write(&info)?;
            Ok(max_id)
        }

        IPC_SET => {
            // Copied in first, before the IPC locks (Linux: the copy
            // may fault)
            let ds = buf.read()?;
            let _w = ns.msg_ids().rwsem.write();
            let queue = ns.msg_ids().obtain_for_set_or_rmid(msqid, cred)?;

            // Linux msgctl_down: past MSGMNB needs CAP_SYS_RESOURCE; below
            // it anyone allowed to IPC_SET may lower or raise the limit
            if ds.msg_qbytes > u64::from(ns.msg_ctlmnb)
                && !crate::fs::dac::capable(cred, crate::task::CAP_SYS_RESOURCE)
            {
                return Err(KernelError::NotPermitted);
            }
            {
                let mut q = queue.q.lock();
                queue.perm().update_perm(
                    Uid::new(ds.msg_perm.uid),
                    Gid::new(ds.msg_perm.gid),
                    ds.msg_perm.mode,
                );
                q.qbytes = ds.msg_qbytes;
            }
            // Senders may fit now; receivers recheck their permission
            queue.waitq.wake_all();

            Ok(0)
        }

        IPC_RMID => {
            let _w = ns.msg_ids().rwsem.write();
            let _queue = ns.msg_ids().obtain_for_set_or_rmid(msqid, cred)?;

            if let Some(removed) = ns.msg_ids().remove(msqid) {
                removed.destroy();
            }

            Ok(0)
        }

        _ => Err(KernelError::InvalidArgument),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::IPC_PRIVATE;
    use crate::task::{CAP_SYS_ADMIN, CAP_SYS_RESOURCE, KernelCap};
    use crate::uaccess::UserMem;
    use crate::util::pod::IntoBytes;
    use alloc::vec;

    fn make_queue(ns: &Arc<IpcNamespace>, key: i32, mode: u16, cred: &Cred) -> Arc<MsgQueue> {
        Arc::new(MsgQueue {
            perm: KernIpcPerm::new(key, mode, cred),
            q: Spinlock::new(MsgState {
                qbytes: u64::from(ns.msg_ctlmnb),
                ..Default::default()
            }),
            waitq: WaitQueue::new(),
        })
    }

    fn cred_with_cap(uid: u32, gid: u32, cap: crate::task::Cap) -> Cred {
        let mut c = Cred::new(Uid::new(uid), Gid::new(gid));
        c.cap_effective = KernelCap(cap.bit());
        c.cap_permitted = c.cap_effective;
        c
    }

    #[test]
    fn msg_stat_and_stat_any_lookup_by_index_and_return_full_id() {
        let ns = Arc::new(IpcNamespace::new_init());
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let other = Cred::new(Uid::new(2000), Gid::new(2000));

        // Force cyclic wrap so slot 0 gets seq == 1 (full_id == 65536 != 0),
        // exercising remove+recreate / non-zero sequence behavior.
        ns.msg_ids().inner.write().set_cursor(32768);
        let q1 = make_queue(&ns, 0x1234, 0o600, &owner);
        let id1 = ns
            .msg_ids()
            .alloc_id(q1, ns.msg_ctlmni)
            .expect("alloc wrapped slot 0");
        assert_eq!(id1 & 0x7fff, 0);
        assert_ne!(id1, 0);

        // Remove and recreate at slot 0 again -> seq == 2, full_id == 131072.
        let removed = ns.msg_ids().remove(id1).expect("remove id1");
        removed.destroy();
        ns.msg_ids().inner.write().set_cursor(32768);
        let q2 = make_queue(&ns, 0x5678, 0o600, &owner);
        let full_id = ns
            .msg_ids()
            .alloc_id(q2, ns.msg_ctlmni)
            .expect("realloc wrapped slot 0");
        assert_eq!(full_id & 0x7fff, 0);
        assert_ne!(full_id, 0);
        assert_ne!(full_id, id1);

        let mem = UserMem::zeroed(core::mem::size_of::<Msqid64Ds>());
        let buf = UserPtr::<Msqid64Ds>::new(mem.addr());

        // MSG_STAT takes slot index 0 (not full_id) and returns full_id.
        let ret = msgctl_in(&ns, 0, MSG_STAT, buf, &owner).expect("MSG_STAT(0)");
        assert_eq!(ret, full_id);
        let ds = mem.get::<Msqid64Ds>(0);
        assert_eq!(ds.msg_perm.key, 0x5678);
        assert_eq!(ds.msg_perm.mode & 0o777, 0o600);
        assert_eq!(ds.msg_qbytes, u64::from(ns.msg_ctlmnb));

        // Passing full_id to IPC_STAT returns 0; passing index 0 to IPC_STAT fails EINVAL.
        assert_eq!(msgctl_in(&ns, full_id, IPC_STAT, buf, &owner), Ok(0));
        assert_eq!(
            msgctl_in(&ns, 0, IPC_STAT, buf, &owner),
            Err(KernelError::InvalidArgument)
        );

        // Unprivileged non-owner gets EACCES on MSG_STAT, but succeeds on MSG_STAT_ANY.
        assert_eq!(
            msgctl_in(&ns, 0, MSG_STAT, buf, &other),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(msgctl_in(&ns, 0, MSG_STAT_ANY, buf, &other), Ok(full_id));
    }

    #[test]
    fn msgctl_null_buffer_returns_efault() {
        let ns = Arc::new(IpcNamespace::new_init());
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let q = make_queue(&ns, IPC_PRIVATE, 0o600, &owner);
        let id = ns.msg_ids().alloc_id(q, ns.msg_ctlmni).expect("alloc");
        let idx = id & 0x7fff;
        let null_buf = UserPtr::<Msqid64Ds>::new(0);

        assert_eq!(
            msgctl_in(&ns, id, IPC_STAT, null_buf, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            msgctl_in(&ns, idx, MSG_STAT, null_buf, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            msgctl_in(&ns, idx, MSG_STAT_ANY, null_buf, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            msgctl_in(&ns, id, IPC_SET, null_buf, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            msgctl_in(&ns, 0, IPC_INFO, null_buf, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            msgctl_in(&ns, 0, MSG_INFO, null_buf, &owner),
            Err(KernelError::BadAddress)
        );
    }

    #[test]
    fn msgctl_ipc_info_and_msg_info_stats_and_max_id() {
        let ns = Arc::new(IpcNamespace::new_init());
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let mem = UserMem::zeroed(core::mem::size_of::<MsgInfo>());
        let buf = UserPtr::<Msqid64Ds>::new(mem.addr());

        // Empty namespace returns max_id == 0 and zeroed usage counters.
        assert_eq!(msgctl_in(&ns, 0, IPC_INFO, buf, &owner), Ok(0));
        let ipc_info = mem.get::<MsgInfo>(0);
        assert_eq!(ipc_info.msgmax, ns.msg_ctlmax as i32);
        assert_eq!(ipc_info.msgmnb, ns.msg_ctlmnb as i32);
        assert_eq!(ipc_info.msgmni, ns.msg_ctlmni as i32);
        assert_eq!(ipc_info.msgssz, MSGSSZ);
        assert_eq!(ipc_info.msgseg, MSGSEG);

        assert_eq!(msgctl_in(&ns, 0, MSG_INFO, buf, &owner), Ok(0));
        let empty_msg_info = mem.get::<MsgInfo>(0);
        assert_eq!(empty_msg_info.msgpool, 0);
        assert_eq!(empty_msg_info.msgmap, 0);
        assert_eq!(empty_msg_info.msgtql, 0);

        // Create two queues (slots 1 and 2) and queue messages in both.
        let q1 = make_queue(&ns, IPC_PRIVATE, 0o600, &owner);
        let id1 = ns
            .msg_ids()
            .alloc_id(q1.clone(), ns.msg_ctlmni)
            .expect("alloc q1");
        let q2 = make_queue(&ns, IPC_PRIVATE, 0o600, &owner);
        let id2 = ns
            .msg_ids()
            .alloc_id(q2.clone(), ns.msg_ctlmni)
            .expect("alloc q2");

        let m1 = Box::new(MsgMsg {
            link: Link::new(),
            mtype: 1,
            mtext: vec![b'a'; 10],
        });
        let m2 = Box::new(MsgMsg {
            link: Link::new(),
            mtype: 2,
            mtext: vec![b'b'; 25],
        });
        assert!(q1.try_send(m1, None).expect("send m1").is_none());
        assert!(q2.try_send(m2, None).expect("send m2").is_none());

        assert_eq!(msgctl_in(&ns, 0, IPC_INFO, buf, &owner), Ok(id2 & 0x7fff));
        assert_eq!(msgctl_in(&ns, 0, MSG_INFO, buf, &owner), Ok(id2 & 0x7fff));
        let info = mem.get::<MsgInfo>(0);
        assert_eq!(info.msgpool, 2);
        assert_eq!(info.msgmap, 2);
        assert_eq!(info.msgtql, 35);

        // Removing q2 updates max_id and MSG_INFO totals.
        assert_eq!(
            msgctl_in(&ns, id2, IPC_RMID, UserPtr::new(0), &owner),
            Ok(0)
        );
        assert_eq!(msgctl_in(&ns, 0, MSG_INFO, buf, &owner), Ok(id1 & 0x7fff));
        let info2 = mem.get::<MsgInfo>(0);
        assert_eq!(info2.msgpool, 1);
        assert_eq!(info2.msgmap, 1);
        assert_eq!(info2.msgtql, 10);
    }

    #[test]
    fn msgctl_set_and_rmid_permissions() {
        let ns = Arc::new(IpcNamespace::new_init());
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let stranger = Cred::new(Uid::new(2000), Gid::new(2000));
        let admin = cred_with_cap(2000, 2000, CAP_SYS_ADMIN);
        let res_owner = cred_with_cap(1000, 1000, CAP_SYS_RESOURCE);

        let q = make_queue(&ns, IPC_PRIVATE, 0o600, &owner);
        let id = ns.msg_ids().alloc_id(q, ns.msg_ctlmni).expect("alloc");

        let mut ds = Msqid64Ds::default();
        ds.msg_perm.uid = 1000;
        ds.msg_perm.gid = 1001;
        ds.msg_perm.mode = 0o640;
        ds.msg_qbytes = u64::from(ns.msg_ctlmnb) / 2;

        let mem = UserMem::with(ds.as_bytes(), 0);
        let buf = UserPtr::<Msqid64Ds>::new(mem.addr());

        // Stranger cannot IPC_SET or IPC_RMID.
        assert_eq!(
            msgctl_in(&ns, id, IPC_SET, buf, &stranger),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            msgctl_in(&ns, id, IPC_RMID, UserPtr::new(0), &stranger),
            Err(KernelError::NotPermitted)
        );

        // Owner can lower qbytes and update mode/gid.
        assert_eq!(msgctl_in(&ns, id, IPC_SET, buf, &owner), Ok(0));

        // Raising qbytes above msg_ctlmnb requires CAP_SYS_RESOURCE.
        ds.msg_qbytes = u64::from(ns.msg_ctlmnb) + 1024;
        mem.write(0, ds.as_bytes());
        assert_eq!(
            msgctl_in(&ns, id, IPC_SET, buf, &owner),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(msgctl_in(&ns, id, IPC_SET, buf, &res_owner), Ok(0));

        // CAP_SYS_ADMIN can remove another user's queue.
        assert_eq!(msgctl_in(&ns, id, IPC_RMID, UserPtr::new(0), &admin), Ok(0));
        assert!(ns.msg_ids().find_by_id(id).is_none());
    }

    #[test]
    fn msg_fits_checked_add_and_take_msg_deleted() {
        let mut st = MsgState::default();
        st.qbytes = u64::MAX;
        st.cbytes = u64::MAX - 4;
        assert!(!MsgQueue::fits(&st, 8));
        assert!(MsgQueue::fits(&st, 4));

        let ns = Arc::new(IpcNamespace::new_init());
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let q = make_queue(&ns, IPC_PRIVATE, 0o600, &owner);
        let id = ns
            .msg_ids()
            .alloc_id(q.clone(), ns.msg_ctlmni)
            .expect("alloc");
        let m = Box::new(MsgMsg {
            link: Link::new(),
            mtype: 1,
            mtext: vec![b'x'; 4],
        });
        assert!(q.try_send(m, None).expect("send").is_none());
        // Once removed, take_msg must observe EIDRM even before destroy() drains q.list.
        assert!(ns.msg_ids().remove(id).is_some());
        assert_eq!(
            q.take_msg(Search::new(0, 0), 16, false, None).err(),
            Some(KernelError::IdentifierRemoved)
        );
    }
}
