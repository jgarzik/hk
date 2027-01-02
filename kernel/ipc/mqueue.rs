//! POSIX Message Queue Implementation
//!
//! Implements Linux-compatible POSIX message queue syscalls:
//! - mq_open, mq_unlink, mq_timedsend, mq_timedreceive, mq_notify, mq_getsetattr
//!
//! ## Design
//!
//! Unlike SysV message queues, POSIX mqueues use file descriptors and are identified
//! by names (raw syscall names have no '/'; libc strips the leading one).
//! Messages are prioritized (higher priority first) and delivered FIFO within
//! the same priority.
//!
//! ## Key Features
//!
//! - File descriptor-based access (integrates with close, read, poll)
//! - Name-based registry (single path component; '/' in a name is EACCES)
//! - Priority-ordered message delivery (0 to MQ_PRIO_MAX-1)
//! - Blocking/non-blocking send and receive with timeouts
//! - SIGEV_SIGNAL and SIGEV_NONE notifications
//!
//! ## References
//!
//! - Linux kernel ipc/mqueue.c
//! - POSIX.1-2017 mq_overview(7)

use crate::fs::FileRef;
use crate::fs::name::FileName;
use crate::ipc::{IpcNamespace, current_ipc_ns};
use crate::signal::Signal;
use crate::time::hrtimer::HrClock;
use crate::time::uapi::{
    LinuxTimespec, SigEvent,
    sigev_notify::{SIGEV_NONE, SIGEV_SIGNAL, SIGEV_THREAD, SIGEV_THREAD_ID},
};
use crate::util::kalloc::{try_arc, try_box};
use crate::util::kmem::TryReserveExt;
use crate::util::list::{BoxList, Link};
use crate::util::rbtree::{RbTree, RbTreeNode, RbTreeNodeReservation};
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::fs::dentry::Dentry;
use crate::fs::file::{File, FileOps, RwFlags, flags};
use crate::fs::inode::{Inode, InodeMode, NULL_INODE_OPS, Timespec as InodeTimespec};
use crate::fs::iov_iter::IovDest;
use crate::fs::uapi::FD_CLOEXEC;
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::RwSem;
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::fdtable::{fget, get_unused_fd_flags};
use crate::task::rlimit;
use crate::task::{Ucount, UcountsRef};
use crate::uaccess::{UserPtr, copy_from_user, copy_to_user, strncpy_from_user};
use crate::util::error::{KernelError, KernelResult};

// Constants (Linux ABI compatible)

/// Maximum message priority (priorities are 0 to MQ_PRIO_MAX-1)
const MQ_PRIO_MAX: u32 = 32768;

/// Default maximum number of messages in queue
const DFLT_MSGMAX: i64 = 10;

/// Default maximum message size
const DFLT_MSGSIZEMAX: i64 = 8192;

/// Hard limit on max messages
const HARD_MSGMAX: i64 = 65536;

/// Hard limit on message size (16MB)
const HARD_MSGSIZEMAX: i64 = 16 * 1024 * 1024;

/// Maximum queue name length
pub const NAME_MAX: usize = 255;

// Open flags
const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_ACCMODE: i32 = 3;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2000000;

/// `SIGEV_THREAD` netlink cookie constants (Linux `include/linux/mqueue.h`).
const NOTIFY_COOKIE_LEN: usize = 32;
const NOTIFY_WOKENUP: u8 = 1;
const NOTIFY_REMOVED: u8 = 2;

// Data Structures

/// Message queue attributes (Linux ABI compatible)
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MqAttr {
    pub mq_flags: i64,
    pub mq_maxmsg: i64,
    pub mq_msgsize: i64,
    pub mq_curmsgs: i64,
    pub __reserved: [i64; 4],
}
crate::pod!(MqAttr {
    mq_flags,
    mq_maxmsg,
    mq_msgsize,
    mq_curmsgs,
    __reserved
});

/// A queued message (Linux struct msg_msg, m_type the priority),
/// allocated before the queue's lock is taken
struct MqMessage {
    link: Link,
    priority: u32,
    data: Vec<u8>,
}

crate::adapter!(MqMsgA, MqMessage, link);

/// One priority's messages, oldest first (Linux posix_msg_tree_node)
type MsgList = BoxList<MqMsgA>;
type MsgNode = RbTreeNodeReservation<u32, MsgList>;

/// A queue's messages and notification state (Linux `info->msg_tree`,
/// `node_cache`, `mq_curmsgs`, `qsize`, and `notify_owner`, under `info->lock`).
struct MsgTree {
    /// A FIFO per priority present, by priority; never an empty one
    tree: RbTree<u32, MsgList>,
    /// A spare tree node (Linux node_cache): filled by a sender that saw
    /// it empty, with a node allocated before the lock, and by a
    /// receiver emptying a priority
    node_cache: Option<MsgNode>,
    /// Messages queued (mq_curmsgs)
    curmsgs: usize,
    /// Their bytes (QSIZE)
    qsize: usize,
    /// Number of receivers currently blocked waiting for a message
    recv_waiters: usize,
    /// Notification registration, folded under `messages` so transition from
    /// empty to non-empty and notification claim happen atomically.
    notify: Option<MqNotify>,
}

impl MsgTree {
    const fn new() -> Self {
        Self {
            tree: RbTree::new(),
            node_cache: None,
            curmsgs: 0,
            qsize: 0,
            recv_waiters: 0,
            notify: None,
        }
    }

    /// Queue `msg` behind those of its priority (Linux msg_insert): a
    /// new priority takes the cached node, else one allocated here,
    /// GFP_ATOMIC under the lock as Linux; ENOMEM gives `msg` back
    fn insert(&mut self, msg: Box<MqMessage>) -> Result<(), Box<MqMessage>> {
        let (prio, len) = (msg.priority, msg.data.len());
        if let Some(list) = self.tree.get_mut(&prio) {
            list.push_back(msg);
        } else {
            let node = match self.node_cache.take() {
                Some(n) => n,
                None => match crate::util::kalloc::with_gfp(
                    crate::mm::alloc::page_alloc::Gfp::ATOMIC,
                    MsgNode::new,
                ) {
                    Ok(n) => n,
                    Err(_) => return Err(msg),
                },
            };
            let mut list = MsgList::new();
            list.push_back(msg);
            self.tree.insert(node.into_node(prio, list));
        }
        self.curmsgs += 1;
        self.qsize += len;
        Ok(())
    }

    /// Take the oldest message of the highest priority (Linux msg_get):
    /// an emptied priority's node goes back to the cache, or to `freed`
    /// (to free after the lock) when the cache is full (msg_tree_erase)
    fn get(&mut self, freed: &mut Option<RbTreeNode<u32, MsgList>>) -> Option<Box<MqMessage>> {
        let prio = *self.tree.last()?.0;
        let list = self.tree.get_mut(&prio).expect("present");
        let msg = list.pop_front().expect("mqueue priority empty");
        if list.is_empty() {
            let node = self.tree.remove_node(&prio).expect("present");
            if self.node_cache.is_none() {
                self.node_cache = Some(node.into_reservation());
            } else {
                *freed = Some(node);
            }
        }
        self.curmsgs -= 1;
        self.qsize -= msg.data.len();
        Some(msg)
    }
}

/// Notification delivery mechanism for [`MqNotify`].
enum MqNotifyKind {
    None,
    Signal { sig: Signal, value: u64 },
    Thread(crate::net::netlink::AttachedCookie),
}

/// Notification registration (Linux info->notify_owner, a referenced
/// struct pid, and notify_self_exec_id): holding the owner's `Pid`
/// keeps its number from naming another process
struct MqNotify {
    owner: Arc<crate::task::pid::Pid>,
    /// The owner's exec generation when it registered
    exec_gen: u64,
    kind: MqNotifyKind,
}

impl MqNotify {
    /// Deliver `NOTIFY_REMOVED` when a `SIGEV_THREAD` registration is cancelled
    /// or its owner closes the queue (Linux `remove_notification`).
    /// Must be called outside `MqQueue.notify` spinlock.
    fn deliver_removed(self) {
        if let MqNotifyKind::Thread(attached) = self.kind {
            attached.deliver(NOTIFY_REMOVED);
        }
    }
}

/// Message queue
struct MqQueue {
    maxmsg: i64,
    msgsize: i64,
    messages: Spinlock<MsgTree>,
    /// `messages.node_cache` is empty, read without the lock to decide
    /// whether to allocate a spare first (Linux reads info->node_cache
    /// unlocked); written under it
    cache_empty: core::sync::atomic::AtomicBool,
    mode: u32,
    uid: u32,
    gid: u32,
    waitq_send: WaitQueue,
    waitq_recv: WaitQueue,
    /// The creator's counters (a reference) and the bytes charged to
    /// them (Linux info->ucounts, mq_bytes), returned when the queue is
    /// freed
    charge: (UcountsRef, u64),
    /// Owning IPC namespace (weak so `IpcNamespace -> MqQueue` never cycles).
    ns: Weak<IpcNamespace>,
}

/// Fixed-capacity stack buffer for formatting `/proc`/mqueue status lines
/// without heap allocation.
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> core::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let b = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = b.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
        Ok(())
    }
}

/// RAII guard that decrements `MsgTree.recv_waiters` if a blocked receiver
/// exits early (signal, timeout, or retry).
struct RecvWaiterGuard<'a> {
    queue: &'a MqQueue,
    armed: bool,
}

impl<'a> RecvWaiterGuard<'a> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RecvWaiterGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut msgs = self.queue.messages.lock();
            msgs.recv_waiters = msgs.recv_waiters.saturating_sub(1);
        }
    }
}

impl Drop for MqQueue {
    /// The queue is gone (unlinked, last file closed): tear down any stale
    /// notification (Linux `mqueue_evict_inode` -> `remove_notification`)
    /// and return its charges.
    fn drop(&mut self) {
        if let Some(n) = self.messages.get_mut().notify.take() {
            n.deliver_removed();
        }
        let ns = self.ns.upgrade();
        mq_uncharge(ns.as_deref(), &self.charge.0, self.charge.1);
    }
}

impl MqQueue {
    /// "QSIZE:... NOTIFY:... SIGNO:... NOTIFY_PID:...\n" (Linux
    /// mqueue_read_file's format), stack-formatted with zero heap allocation.
    fn status(&self) -> StackBuf<96> {
        let msgs = self.messages.lock();
        let qsize = msgs.qsize;
        let (notify, signo, pid) = match msgs.notify.as_ref() {
            Some(n) => {
                let (ntype, sig) = match &n.kind {
                    MqNotifyKind::Signal { sig, .. } => (SIGEV_SIGNAL, sig.nr()),
                    MqNotifyKind::None => (SIGEV_NONE, 0),
                    MqNotifyKind::Thread { .. } => (SIGEV_THREAD, 0),
                };
                // In the reader's namespace (Linux mqueue_read_file:
                // pid_vnr)
                (ntype, sig, n.owner.vnr())
            }
            None => (0, 0, 0),
        };
        drop(msgs);
        let mut out = StackBuf::new();
        let _ = writeln!(
            out,
            "QSIZE:{qsize:<10} NOTIFY:{notify:<5} SIGNO:{signo:<5} NOTIFY_PID:{pid:<6}"
        );
        out
    }

    /// A queue charged as `charge` (see [`mq_charge`])
    fn new(
        mode: u32,
        maxmsg: i64,
        msgsize: i64,
        charge: (UcountsRef, u64),
        ns: &Arc<IpcNamespace>,
    ) -> Self {
        // Get current task's effective uid/gid as owner
        let (fsuid, fsgid) = crate::task::with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()));
        Self {
            maxmsg,
            msgsize,
            messages: Spinlock::new(MsgTree::new()),
            cache_empty: core::sync::atomic::AtomicBool::new(true),
            mode,
            // Linux mqueue_get_inode: the creator's fsuid and fsgid
            uid: fsuid,
            gid: fsgid,
            waitq_send: WaitQueue::new(),
            waitq_recv: WaitQueue::new(),
            charge,
            ns: Arc::downgrade(ns),
        }
    }

    /// Check if the given access mode is permitted (Linux mq_open:
    /// inode_permission of the queue's inode, generic_permission)
    fn check_access(&self, access_mode: i32) -> bool {
        use crate::fs::dac::{MAY_READ, MAY_WRITE};
        let mask = match access_mode {
            O_RDONLY => MAY_READ,
            O_WRONLY => MAY_WRITE,
            O_RDWR => MAY_READ | MAY_WRITE,
            // Linux ACC_MODE(3): grants neither read nor write; DAC passes.
            _ => return true,
        };
        crate::task::with_current_cred(|cred| {
            crate::fs::dac::permission_ids(
                cred,
                self.uid,
                self.gid,
                self.mode as u16 & 0o777,
                false,
                mask,
            )
        })
        .is_ok()
    }

    /// May the caller remove it (Linux mq_unlink: vfs_unlink in the
    /// mqueue root, a 01777 directory owned by root): write and search
    /// there are everyone's, so the sticky bit decides (check_sticky):
    /// the queue's owner, the directory's (root) or CAP_FOWNER
    fn may_unlink(&self) -> bool {
        let fsuid = crate::task::current_fsuid();
        fsuid.raw() == self.uid || fsuid.is_root() || crate::task::capable(crate::task::CAP_FOWNER)
    }

    fn get_attr(&self, nonblock: bool) -> MqAttr {
        let msgs = self.messages.lock();
        MqAttr {
            mq_flags: if nonblock { i64::from(O_NONBLOCK) } else { 0 },
            mq_maxmsg: self.maxmsg,
            mq_msgsize: self.msgsize,
            mq_curmsgs: msgs.curmsgs as i64,
            __reserved: [0; 4],
        }
    }

    /// Queue `msg` (Linux do_mq_timedsend): allocated before the lock,
    /// as is a spare tree node when the cache looks empty (stashed in
    /// the cache under the lock, else freed after it).
    fn send(&self, msg: Box<MqMessage>, nonblock: bool, deadline: Option<u64>) -> KernelResult<()> {
        use core::sync::atomic::Ordering::Relaxed;
        let mut msg = Some(msg);
        let mut spare = if self.cache_empty.load(Relaxed) {
            MsgNode::new().ok()
        } else {
            None
        };
        loop {
            {
                let mut msgs = self.messages.lock();
                if (msgs.curmsgs as i64) < self.maxmsg {
                    if msgs.node_cache.is_none() {
                        msgs.node_cache = spare.take();
                    }
                    let r = msgs.insert(msg.take().expect("sent once"));
                    self.cache_empty.store(msgs.node_cache.is_none(), Relaxed);
                    if r.is_err() {
                        return Err(KernelError::OutOfMemory);
                    }

                    // POSIX / Linux `pipelined_send`: only fire & consume
                    // `mq_notify` on the empty -> non-empty transition when no
                    // receiver is already blocked waiting for a message.
                    let notify = (msgs.curmsgs == 1 && msgs.recv_waiters == 0)
                        .then(|| msgs.notify.take())
                        .flatten();
                    drop(msgs);

                    if let Some(n) = notify {
                        Self::deliver_notification(n);
                    }

                    // Wake up receivers
                    self.waitq_recv.wake_all();
                    return Ok(());
                }
            }

            if nonblock {
                return Err(KernelError::WouldBlock);
            }

            // Wait for space (Linux wq_sleep: ERESTARTSYS, ETIMEDOUT)
            let room = || (self.messages.lock().curmsgs as i64) < self.maxmsg;
            match self.waitq_send.wait_event_interruptible_deadline(
                room,
                deadline,
                HrClock::Realtime,
            ) {
                Ok(true) => {}
                Ok(false) => return Err(KernelError::TimedOut),
                Err(e) => return Err(e),
            }
        }
    }

    fn receive(&self, nonblock: bool, deadline: Option<u64>) -> KernelResult<(Vec<u8>, u32)> {
        let mut waiter = RecvWaiterGuard {
            queue: self,
            armed: false,
        };
        loop {
            {
                // A node freed by the receive goes after the lock
                let mut freed = None;
                let mut msgs = self.messages.lock();
                // The oldest of the highest priority; the caller copies
                // it out, so no kernel buffer is sized by the user's
                // request
                if let Some(msg) = msgs.get(&mut freed) {
                    if waiter.armed {
                        msgs.recv_waiters = msgs.recv_waiters.saturating_sub(1);
                        waiter.disarm();
                    }
                    self.cache_empty.store(
                        msgs.node_cache.is_none(),
                        core::sync::atomic::Ordering::Relaxed,
                    );
                    drop(msgs);

                    // Wake up senders
                    self.waitq_send.wake_all();
                    return Ok((msg.data, msg.priority));
                }
                if nonblock {
                    return Err(KernelError::WouldBlock);
                }
                if !waiter.armed {
                    msgs.recv_waiters += 1;
                    waiter.armed = true;
                }
            }

            // Wait for messages
            let ready = || self.messages.lock().curmsgs != 0;
            match self.waitq_recv.wait_event_interruptible_deadline(
                ready,
                deadline,
                HrClock::Realtime,
            ) {
                Ok(true) => {}
                Ok(false) => return Err(KernelError::TimedOut),
                Err(e) => return Err(e),
            }
        }
    }

    fn deliver_notification(n: MqNotify) {
        // The registrant's authority, not the sender's (Linux
        // __do_notify sends without the kill permission check), and
        // only to the process that registered: not after it exited
        // or exec'd (Linux __do_notify: pid_task and self_exec_id;
        // a released process has no task to send to); SIGEV_NONE
        // sends nothing
        match n.kind {
            MqNotifyKind::None => {}
            MqNotifyKind::Signal { sig, value } => {
                if n.owner.exec_gen() == n.exec_gen {
                    let info = mesgq_info(sig, value, &n.owner);
                    // To the registrant's struct pid, never its number
                    let _ = crate::signal::kill_pid_info(&n.owner, sig, info, |_, _| Ok(()));
                }
            }
            MqNotifyKind::Thread(attached) => {
                attached.deliver(NOTIFY_WOKENUP);
            }
        }
    }
}

/// SI_MESGQ info from the current task, the process that made the queue
/// non-empty, as the registrant `owner`'s namespace numbers it, with its
/// sigev_value (Linux __do_notify: task_tgid_nr_ns(current,
/// ns_of_pid(notify_owner)))
fn mesgq_info(sig: Signal, value: u64, owner: &crate::task::pid::Pid) -> crate::signal::SendInfo {
    use crate::signal::{SendInfo, SigFields, SigInfo, si_code};
    let me = crate::task::current::current_pid();
    let fields = SigFields::Rt {
        pid: crate::task::pid::nr_ns(me, owner.ns()) as i32,
        uid: crate::task::current_uid().raw(),
        value,
    };
    SendInfo::Info(SigInfo::new(sig, si_code::SI_MESGQ, fields))
}

/// A message queue descriptor's private data
struct MqFile {
    queue: Arc<MqQueue>,
    access_mode: i32,
}

/// File operations for message queue
struct MqFileOps;

static MQ_FOPS: MqFileOps = MqFileOps;

/// The queue behind a message queue file
fn mq_of(file: &File) -> Option<&MqFile> {
    file.private_ref::<MqFile>()
}

impl FileOps for MqFileOps {
    fn can_splice_read(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_write(&self, _file: &File) -> bool {
        false
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    /// The queue's status line (Linux mqueue_read_file): bytes queued
    /// and the notification registered; no message is consumed. The
    /// file position moves through the line.
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        _flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let mq = mq_of(file).ok_or(KernelError::BadFd)?;
        let line = mq.queue.status();
        let pos = at.unwrap_or_else(|| file.get_pos()) as usize;
        let n = to.copy_to(line.as_bytes().get(pos..).unwrap_or(&[]))?;
        if at.is_none() {
            file.advance_pos(n as u64);
        }
        Ok(n)
    }

    fn poll<'f>(&'f self, file: &'f File, table: Option<&mut PollTable<'f>>) -> u16 {
        let Some(mq) = mq_of(file) else {
            return crate::io::poll::POLLERR;
        };
        if let Some(pt) = table {
            pt.poll_wait(&mq.queue.waitq_recv);
            pt.poll_wait(&mq.queue.waitq_send);
        }
        let msgs = mq.queue.messages.lock();
        let mut events = 0u16;

        if msgs.curmsgs != 0 {
            events |= POLLIN | POLLRDNORM;
        }
        if (msgs.curmsgs as i64) < mq.queue.maxmsg {
            events |= POLLOUT | POLLWRNORM;
        }

        events
    }

    /// The owner closing any descriptor of the queue drops its
    /// registration and notifies `NOTIFY_REMOVED` for `SIGEV_THREAD`
    /// (Linux mqueue_flush_file)
    fn flush(&self, file: &File) {
        if let Some(mq) = mq_of(file)
            && let Some(me_pid) = crate::task::pid::current_tgid_pid()
        {
            let removed = {
                let mut msgs = mq.queue.messages.lock();
                if msgs
                    .notify
                    .as_ref()
                    .is_some_and(|n| Arc::ptr_eq(&n.owner, &me_pid))
                {
                    msgs.notify.take()
                } else {
                    None
                }
            };
            if let Some(n) = removed {
                n.deliver_removed();
            }
        }
    }
}

// Per-IPC-Namespace Registry and Accounting

/// Per-`IpcNamespace` POSIX mqueue registry and queue counter (Linux
/// `ipc_namespace->mq_mnt` + `mq_queues_count` under `mq_lock`).
pub(super) struct MqNamespace {
    /// Queues by name (sleeping `RwSem`; last `Arc<MqQueue>` dropped outside).
    registry: RwSem<RbTree<FileName, Arc<MqQueue>>>,
    /// Active queue count in this namespace (spin leaf, under `registry` and
    /// `MqQueue::drop`).
    acct: Spinlock<u32>,
}

impl MqNamespace {
    pub(super) const fn new() -> Self {
        Self {
            registry: RwSem::new(RbTree::new()),
            acct: Spinlock::new(0),
        }
    }
}

static MQ_NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Queues per IPC namespace without CAP_SYS_RESOURCE (Linux
/// DFLT_QUEUESMAX, fs.mqueue.queues_max)
const QUEUES_MAX: u32 = 256;

/// sizeof(struct msg_msg) and sizeof(struct posix_msg_tree_node) on
/// 64-bit Linux: the per-message overhead in a queue's charge
const MSG_MSG_SIZE: u64 = 48;
const MSG_TREE_NODE_SIZE: u64 = 48;

/// What a queue of `maxmsg` messages of `msgsize` bytes charges its
/// creator against RLIMIT_MSGQUEUE (Linux mqueue_get_inode's mq_bytes);
/// both positive and capped by mq_attr_ok, so the sum fits
fn mq_bytes(maxmsg: i64, msgsize: i64) -> u64 {
    let (m, s) = (maxmsg as u64, msgsize as u64);
    m * MSG_MSG_SIZE + m.min(u64::from(MQ_PRIO_MAX)) * MSG_TREE_NODE_SIZE + m * s
}

/// Charge a new queue of `bytes` to `ns` and the caller's real uid's counters
/// (Linux mqueue_create_attr, mqueue_get_inode): ENOSPC past QUEUES_MAX
/// without CAP_SYS_RESOURCE, EMFILE past `limit` (the caller's
/// RLIMIT_MSGQUEUE); the charge, holding a reference to the counters
fn mq_charge(ns: &IpcNamespace, bytes: u64, limit: u64) -> Result<(UcountsRef, u64), KernelError> {
    let ucounts = crate::task::current_ucounts();
    let cap = crate::task::capable(crate::task::CAP_SYS_RESOURCE);
    let mut queues = ns.mq.acct.lock();
    if *queues >= QUEUES_MAX && !cap {
        return Err(KernelError::NoSpace);
    }
    let n = ucounts.inc(Ucount::Msgqueue, bytes);
    if n == u64::MAX || (limit != rlimit::RLIM_INFINITY && n > limit) {
        ucounts.dec(Ucount::Msgqueue, bytes);
        return Err(KernelError::ProcessFileLimit);
    }
    *queues += 1;
    drop(queues);
    Ok((ucounts, bytes))
}

/// Return a queue's charge (Linux mqueue_evict_inode); the reference
/// goes with the queue, after the lock
fn mq_uncharge(ns: Option<&IpcNamespace>, ucounts: &UcountsRef, bytes: u64) {
    if let Some(ns) = ns {
        let mut queues = ns.mq.acct.lock();
        *queues = queues.saturating_sub(1);
    }
    ucounts.dec(Ucount::Msgqueue, bytes);
}

fn create_mq_file(queue: Arc<MqQueue>, access_mode: i32, oflag: i32) -> KernelResult<FileRef> {
    // Create anonymous inode
    let mode = InodeMode::regular(0o644);
    let inode = Inode::alloc(Inode::new(
        MQ_NEXT_ID.fetch_add(1, AtomicOrdering::Relaxed),
        mode,
        0,                           // uid
        0,                           // gid
        0,                           // size
        InodeTimespec::from_secs(0), // mtime
        None,                        // no superblock
        &NULL_INODE_OPS,
    ))?;

    let dentry = crate::fs::DentryRef::new(Dentry::new_anonymous(b"mqueue", Some(inode))?)?;

    let mut file_flags = match access_mode {
        O_RDONLY => flags::O_RDONLY,
        O_WRONLY => flags::O_WRONLY,
        O_RDWR => flags::O_RDWR,
        _ => flags::O_ACCMODE,
    };

    if oflag & O_NONBLOCK != 0 {
        file_flags |= flags::O_NONBLOCK;
    }

    let private = try_arc(MqFile { queue, access_mode })?;
    File::try_alloc_anon(dentry, None, file_flags, &MQ_FOPS, private)
}

// Syscall Implementations

/// Validate a raw mq_open/mq_unlink name.
///
/// The raw syscall name has no leading '/' (libc strips it). Linux looks the
/// name up as a single component in the mqueue fs root
/// (ipc/mqueue.c -> lookup_noperm_common() in fs/namei.c): an empty name is
/// ENOENT (getname), "." / ".." or any '/' is EACCES.
fn validate_mq_name(name: &[u8]) -> Result<(), KernelError> {
    if name.is_empty() {
        return Err(KernelError::NotFound);
    }
    if name.len() > NAME_MAX {
        return Err(KernelError::NameTooLong);
    }
    if crate::fs::name::is_dot_or_dotdot(name) || name.contains(&b'/') {
        return Err(KernelError::PermissionDenied);
    }
    Ok(())
}

/// mq_open - open a message queue
/// Linux mq_attr_ok: both values positive; without CAP_SYS_RESOURCE a
/// queue is capped at the soft defaults, with it at the hard maxima; the
/// total storage must not overflow (EOVERFLOW).
fn mq_attr_ok(maxmsg: i64, msgsize: i64) -> Result<(i64, i64), KernelError> {
    if maxmsg <= 0 || msgsize <= 0 {
        return Err(KernelError::InvalidArgument);
    }
    let (max_m, max_s) = if crate::task::capable(crate::task::CAP_SYS_RESOURCE) {
        (HARD_MSGMAX, HARD_MSGSIZEMAX)
    } else {
        (DFLT_MSGMAX, DFLT_MSGSIZEMAX)
    };
    if maxmsg > max_m || msgsize > max_s {
        return Err(KernelError::InvalidArgument);
    }
    // Total bytes must not overflow (Linux checks maxmsg*msgsize)
    (maxmsg as u64)
        .checked_mul(msgsize as u64)
        .ok_or(KernelError::Overflow)?;
    Ok((maxmsg, msgsize))
}

pub fn sys_mq_open(
    name_ptr: UserPtr<u8>,
    oflag: i32,
    mode: u32,
    attr_ptr: UserPtr<MqAttr>,
) -> KernelResult<crate::task::Fd> {
    // Longer than NAME_MAX: ENAMETOOLONG (Linux: the lookup of the
    // name in the mqueue root)
    let name = strncpy_from_user(name_ptr.addr(), NAME_MAX + 1)?;
    validate_mq_name(&name)?;
    let queue_name = FileName::try_new(&name)?;
    let access_mode = oflag & O_ACCMODE;

    // Check flags
    let creating = (oflag & O_CREAT) != 0;
    let exclusive = (oflag & O_EXCL) != 0;

    // Attributes are read before the registry is locked (Linux do_mq_open
    // copies them first; no user access under a spinlock)
    let attr_in = if creating && !attr_ptr.is_null() {
        Some(attr_ptr.read()?)
    } else {
        None
    };

    // Reserve FD slot up front (Linux do_mq_open: get_unused_fd_flags before
    // creating the queue) so EMFILE/ENOMEM never leaves an orphaned queue in
    // the namespace registry.
    let fd_flags = if oflag & O_CLOEXEC != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let ufd = get_unused_fd_flags(fd_flags)?;
    let node_res = if creating {
        Some((RbTreeNodeReservation::new()?, FileName::try_new(&name)?))
    } else {
        None
    };

    // Read umask and RLIMIT_MSGQUEUE before locking the registry.
    let umask = crate::task::current::current_fs().map_or(0o022, |fs| fs.get_umask());
    let effective_mode = (mode & !u32::from(umask)) & 0o777;
    let msgq_limit = rlimit::rlimit(rlimit::RLIMIT_MSGQUEUE);
    let ns = current_ipc_ns();

    // Try to find or create queue
    let (queue, rollback_name) = {
        let mut registry = ns.mq.registry.write();

        if let Some(q) = registry.get(&queue_name) {
            if creating && exclusive {
                return Err(KernelError::AlreadyExists);
            }
            // Check access permissions
            if !q.check_access(access_mode) {
                return Err(KernelError::PermissionDenied);
            }
            (q.clone(), None)
        } else {
            if !creating {
                return Err(KernelError::NotFound);
            }

            // Read attributes if provided (Linux mq_attr_ok)
            let (maxmsg, msgsize) = match attr_in {
                Some(attr) => mq_attr_ok(attr.mq_maxmsg, attr.mq_msgsize)?,
                None => (DFLT_MSGMAX, DFLT_MSGSIZEMAX),
            };

            let charge = mq_charge(&ns, mq_bytes(maxmsg, msgsize), msgq_limit)?;
            // A queue that cannot be made returns its charge as it drops
            let queue = try_arc(MqQueue::new(effective_mode, maxmsg, msgsize, charge, &ns))?;

            let (res, rb_name) = node_res.expect("reserved when creating");
            registry.insert(res.into_node(queue_name, queue.clone()));
            (queue, Some(rb_name))
        }
    };

    let file = match create_mq_file(queue.clone(), access_mode, oflag) {
        Ok(f) => f,
        Err(e) => {
            if let Some(rb_name) = rollback_name {
                let removed = {
                    let mut registry = ns.mq.registry.write();
                    if registry
                        .get(&rb_name)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &queue))
                    {
                        registry.remove_node(&rb_name)
                    } else {
                        None
                    }
                };
                drop(removed);
            }
            return Err(e);
        }
    };
    Ok(ufd.install(file))
}

/// mq_unlink - remove a message queue
pub fn sys_mq_unlink(name_ptr: UserPtr<u8>) -> KernelResult<()> {
    // Longer than NAME_MAX: ENAMETOOLONG (Linux: the lookup of the
    // name in the mqueue root)
    let name = strncpy_from_user(name_ptr.addr(), NAME_MAX + 1)?;
    validate_mq_name(&name)?;
    let queue_name = FileName::try_new(&name)?;
    let ns = current_ipc_ns();

    // Drop any last `Arc<MqQueue>` (which runs `deliver_removed` and
    // `mq_uncharge`) after releasing `ns.mq.registry.write()`.
    let removed = {
        let mut registry = ns.mq.registry.write();
        let q = registry.get(&queue_name).ok_or(KernelError::NotFound)?;
        // The mqueue root's sticky bit (Linux may_delete): EPERM
        if !q.may_unlink() {
            return Err(KernelError::NotPermitted);
        }
        registry.remove_node(&queue_name)
    };
    drop(removed);
    Ok(())
}

/// mq_timedsend - send a message to a queue
pub fn sys_mq_timedsend(
    mqdes: crate::task::Fd,
    msg_ptr: UserPtr<u8>,
    msg_len: usize,
    msg_prio: u32,
    abs_timeout: UserPtr<LinuxTimespec>,
) -> KernelResult<()> {
    // Validate priority
    if msg_prio >= MQ_PRIO_MAX {
        return Err(KernelError::InvalidArgument);
    }
    let file = fget(mqdes)?;
    let mq_ops = mq_of(&file).ok_or(KernelError::BadFd)?;

    // Check write permission (`O_ACCMODE == 3` grants neither read nor write)
    if mq_ops.access_mode != O_WRONLY && mq_ops.access_mode != O_RDWR {
        return Err(KernelError::BadFd);
    }

    // Check message size (msgsize is positive: mq_attr_ok)
    if msg_len > mq_ops.queue.msgsize as usize {
        return Err(KernelError::MessageTooLong);
    }

    // Read message from user space (bounded by msgsize, fallible)
    let mut msg_buf = crate::util::kmem::try_vec(msg_len, 0u8)?;
    if msg_len > 0 {
        copy_from_user(&mut msg_buf, msg_ptr.addr(), msg_len)?;
    }

    // Allocated before the queue's lock (Linux load_msg)
    let msg = try_box(MqMessage {
        link: Link::new(),
        priority: msg_prio,
        data: msg_buf,
    })?;
    // Validate abs_timeout up front (matching Linux `do_mq_timedsend` ->
    // `prepare_timeout`, which checks `timespec64_valid` even when nonblocking).
    let deadline = LinuxTimespec::read_user_opt(abs_timeout)?
        .map(|ts| ts.to_abs_deadline())
        .transpose()?;
    let nonblock = (file.get_flags() & flags::O_NONBLOCK) != 0;
    mq_ops.queue.send(msg, nonblock, deadline)
}

/// mq_timedreceive - receive a message from a queue
pub fn sys_mq_timedreceive(
    mqdes: crate::task::Fd,
    msg_ptr: UserPtr<u8>,
    msg_len: usize,
    prio_ptr: UserPtr<u32>,
    abs_timeout: UserPtr<LinuxTimespec>,
) -> KernelResult<usize> {
    let file = fget(mqdes)?;
    let mq_ops = mq_of(&file).ok_or(KernelError::BadFd)?;

    // Check read permission (`O_ACCMODE == 3` grants neither read nor write)
    if mq_ops.access_mode != O_RDONLY && mq_ops.access_mode != O_RDWR {
        return Err(KernelError::BadFd);
    }

    // Check buffer size (msgsize is positive: mq_attr_ok)
    if msg_len < mq_ops.queue.msgsize as usize {
        return Err(KernelError::MessageTooLong);
    }

    // Validate abs_timeout up front (matching Linux `do_mq_timedreceive` ->
    // `prepare_timeout`).
    let deadline = LinuxTimespec::read_user_opt(abs_timeout)?
        .map(|ts| ts.to_abs_deadline())
        .transpose()?;
    let nonblock = (file.get_flags() & flags::O_NONBLOCK) != 0;
    let (data, prio) = mq_ops.queue.receive(nonblock, deadline)?;
    let len = data.len().min(msg_len);

    // Write message to user space
    if len > 0 {
        copy_to_user(msg_ptr.addr(), &data[..len])?;
    }

    // Write priority if requested
    if !prio_ptr.is_null() {
        prio_ptr.write(&prio)?;
    }

    Ok(len)
}

/// mq_notify - register for notification
pub fn sys_mq_notify(mqdes: crate::task::Fd, sevp_ptr: UserPtr<SigEvent>) -> KernelResult<()> {
    // The sigevent is read and checked before the descriptor is looked
    // up (Linux sys_mq_notify, do_mq_notify)
    let kind = SigEvent::read_user_opt(sevp_ptr)?
        .map(notify_event)
        .transpose()?;
    let file = fget(mqdes)?;
    let mq_ops = mq_of(&file).ok_or(KernelError::BadFd)?;

    let owner = crate::task::pid::current_tgid_pid().ok_or(KernelError::NoProcess)?;

    let Some(kind) = kind else {
        // Remove notification (only if this thread group owns it; match by
        // `Arc<Pid>` identity, not numeric PID, to prevent PID-reuse races).
        let removed = {
            let mut msgs = mq_ops.queue.messages.lock();
            if msgs
                .notify
                .as_ref()
                .is_some_and(|n| Arc::ptr_eq(&n.owner, &owner))
            {
                msgs.notify.take()
            } else {
                None
            }
        };
        if let Some(n) = removed {
            n.deliver_removed();
        }
        return Ok(()); // Not an error to remove non-existent
    };

    // Check if already registered (Linux do_mq_notify: EBUSY if any owner exists)
    let mut msgs = mq_ops.queue.messages.lock();
    if msgs.notify.is_some() {
        return Err(KernelError::Busy);
    }

    // Register notification
    msgs.notify = Some(MqNotify {
        exec_gen: owner.exec_gen(),
        owner,
        kind,
    });

    Ok(())
}

/// mq_notify's sigevent validation (Linux do_mq_notify):
/// SIGEV_NONE, SIGEV_SIGNAL with valid signal 1.._NSIG, or SIGEV_THREAD with
/// a 32-byte user cookie (`sigev_value`) and an `AF_NETLINK` fd (`sigev_signo`).
fn notify_event(sev: SigEvent) -> KernelResult<MqNotifyKind> {
    match sev.sigev_notify {
        SIGEV_NONE => Ok(MqNotifyKind::None),
        SIGEV_SIGNAL => {
            let sig = Signal::from_int(sev.sigev_signo).ok_or(KernelError::InvalidArgument)?;
            Ok(MqNotifyKind::Signal {
                sig,
                value: sev.sigev_value,
            })
        }
        SIGEV_THREAD => {
            let mut cookie = Vec::new();
            cookie.ktry_reserve_exact(NOTIFY_COOKIE_LEN)?;
            let mut raw = [0u8; NOTIFY_COOKIE_LEN];
            copy_from_user(&mut raw, sev.sigev_value, NOTIFY_COOKIE_LEN)?;
            cookie.extend_from_slice(&raw);
            let sock = crate::net::netlink::getsockbyfd(sev.sigev_signo)?;
            let attached = sock.attach_notify_cookie(cookie)?;
            Ok(MqNotifyKind::Thread(attached))
        }
        // Linux mqueue notify does not take SIGEV_THREAD_ID (only timers do)
        SIGEV_THREAD_ID => Err(KernelError::InvalidArgument),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// mq_getsetattr - get/set message queue attributes
pub fn sys_mq_getsetattr(
    mqdes: crate::task::Fd,
    newattr_ptr: UserPtr<MqAttr>,
    oldattr_ptr: UserPtr<MqAttr>,
) -> KernelResult<()> {
    // Copy and validate `newattr` before touching the file or queue locks
    // (Linux do_mq_getsetattr: unknown flags outside O_NONBLOCK -> EINVAL).
    let new_attr = if !newattr_ptr.is_null() {
        let na = newattr_ptr.read()?;
        if (na.mq_flags & !i64::from(O_NONBLOCK)) != 0 {
            return Err(KernelError::InvalidArgument);
        }
        Some(na)
    } else {
        None
    };
    let file = fget(mqdes)?;
    let mq_ops = mq_of(&file).ok_or(KernelError::BadFd)?;

    // O_NONBLOCK is per-open-file (Linux mqueue `f_flags`), updated atomically
    // under `File.f_lock` before reading `curmsgs` under `MqQueue.messages`.
    let old_nonblock = match new_attr {
        Some(na) => file.swap_nonblock((na.mq_flags & i64::from(O_NONBLOCK)) != 0),
        None => (file.get_flags() & flags::O_NONBLOCK) != 0,
    };

    if !oldattr_ptr.is_null() {
        oldattr_ptr.write(&mq_ops.queue.get_attr(old_nonblock))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_buf_formats_status_line_without_heap() {
        let mut sb: StackBuf<96> = StackBuf::new();
        let _ = writeln!(
            sb,
            "QSIZE:{:<10} NOTIFY:{:<5} SIGNO:{:<5} NOTIFY_PID:{:<6}",
            42, 0, 0, 0
        );
        let s = core::str::from_utf8(sb.as_bytes()).expect("utf8");
        assert!(s.starts_with("QSIZE:42 "));
        assert!(s.ends_with('\n'));
    }
}
