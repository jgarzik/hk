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
use crate::signal::Signal;
use crate::time::hrtimer::HrClock;
use crate::util::kalloc::{try_arc, try_box};
use crate::util::list::{BoxList, Link};
use crate::util::rbtree::{RbTree, RbTreeNode, RbTreeNodeReservation};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::fs::dentry::Dentry;
use crate::fs::file::{File, FileOps, RwFlags, flags};
use crate::fs::inode::{Inode, InodeMode, NULL_INODE_OPS, Timespec as InodeTimespec};
use crate::fs::io::{fd_install, fget};
use crate::fs::iov_iter::IovDest;
use crate::io::pipe::FD_CLOEXEC;
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::RwSem;
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::rlimit;
use crate::task::{Ucount, UcountsRef};
use crate::uaccess::{UserPtr, copy_from_user, copy_to_user, strncpy_from_user};
use crate::util::error::{KernelError, KernelResult};

// ============================================================================
// Constants (Linux ABI compatible)
// ============================================================================

/// Maximum message priority (priorities are 0 to MQ_PRIO_MAX-1)
pub const MQ_PRIO_MAX: u32 = 32768;

/// Default maximum number of messages in queue
pub const DFLT_MSGMAX: i64 = 10;

/// Default maximum message size
pub const DFLT_MSGSIZEMAX: i64 = 8192;

/// Hard limit on max messages
pub const HARD_MSGMAX: i64 = 65536;

/// Hard limit on message size (16MB)
pub const HARD_MSGSIZEMAX: i64 = 16 * 1024 * 1024;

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

// Notification types
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD: i32 = 2;
const SIGEV_THREAD_ID: i32 = 4;

/// `SIGEV_THREAD` netlink cookie constants (Linux `include/linux/mqueue.h`).
const NOTIFY_COOKIE_LEN: usize = 32;
const NOTIFY_WOKENUP: u8 = 1;
const NOTIFY_REMOVED: u8 = 2;

// ============================================================================
// Data Structures
// ============================================================================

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

/// sigevent structure (Linux ABI compatible)
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SigEvent {
    pub sigev_value: u64,
    pub sigev_signo: i32,
    pub sigev_notify: i32,
    pub sigev_notify_tid: i32,
    pub _pad: [i32; 11],
}
crate::pod!(SigEvent {
    sigev_value,
    sigev_signo,
    sigev_notify,
    sigev_notify_tid,
    _pad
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
pub struct MqQueue {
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
}

impl Drop for MqQueue {
    /// The queue is gone (unlinked, last file closed): tear down any stale
    /// notification (Linux `mqueue_evict_inode` -> `remove_notification`)
    /// and return its charges.
    fn drop(&mut self) {
        if let Some(n) = self.messages.get_mut().notify.take() {
            n.deliver_removed();
        }
        mq_uncharge(&self.charge.0, self.charge.1);
    }
}

impl MqQueue {
    /// "QSIZE:... NOTIFY:... SIGNO:... NOTIFY_PID:...\n" (Linux
    /// mqueue_read_file's format)
    fn status(&self) -> alloc::string::String {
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
        alloc::format!(
            "QSIZE:{qsize:<10} NOTIFY:{notify:<5} SIGNO:{signo:<5} NOTIFY_PID:{pid:<6}\n"
        )
    }

    /// A queue charged as `charge` (see [`mq_charge`])
    fn new(mode: u32, maxmsg: i64, msgsize: i64, charge: (UcountsRef, u64)) -> Self {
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
        }
    }

    /// Check if the given access mode is permitted (Linux mq_open:
    /// inode_permission of the queue's inode, generic_permission)
    fn check_access(&self, access_mode: i32) -> bool {
        use crate::fs::dac::{MAY_READ, MAY_WRITE};
        let mask = match access_mode {
            O_RDONLY => MAY_READ,
            O_WRONLY => MAY_WRITE,
            _ => MAY_READ | MAY_WRITE,
        };
        crate::task::with_current_cred(|cred| {
            crate::fs::dac::permission_ids(
                cred,
                self.uid,
                self.gid,
                self.mode as u16 & 0o7777,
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
    /// the cache under the lock, else freed after it)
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

                    // Claim notification atomically while still holding
                    // `messages` on the empty -> non-empty transition.
                    let notify = (msgs.curmsgs == 1).then(|| msgs.notify.take()).flatten();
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
        loop {
            {
                // A node freed by the receive goes after the lock
                let mut freed = None;
                let mut msgs = self.messages.lock();
                // The oldest of the highest priority; the caller copies
                // it out, so no kernel buffer is sized by the user's
                // request
                if let Some(msg) = msgs.get(&mut freed) {
                    self.cache_empty.store(
                        msgs.node_cache.is_none(),
                        core::sync::atomic::Ordering::Relaxed,
                    );
                    drop(msgs);

                    // Wake up senders
                    self.waitq_send.wake_all();
                    return Ok((msg.data, msg.priority));
                }
            }

            if nonblock {
                return Err(KernelError::WouldBlock);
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
pub struct MqFile {
    queue: Arc<MqQueue>,
    access_mode: i32,
}

/// File operations for message queue
pub struct MqFileOps;

static MQ_FOPS: MqFileOps = MqFileOps;

/// The queue behind a message queue file
fn mq_of(file: &File) -> Option<&MqFile> {
    file.private_ref::<MqFile>()
}

impl FileOps for MqFileOps {
    fn as_any(&self) -> &dyn Any {
        self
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

    fn poll(&self, file: &File, table: Option<&mut PollTable<'_>>) -> u16 {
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
        if let Some(mq) = mq_of(file) {
            let me = crate::task::current::current_pid();
            let removed = {
                let mut msgs = mq.queue.messages.lock();
                if msgs
                    .notify
                    .as_ref()
                    .is_some_and(|n| u64::from(n.owner.nr()) == me)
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

// ============================================================================
// Global Registry
// ============================================================================

/// The queues by name (Linux: the mqueue root directory, under its
/// i_rwsem): sleeping, as a create allocates the queue under it
static MQ_REGISTRY: RwSem<BTreeMap<FileName, Arc<MqQueue>>> = RwSem::new(BTreeMap::new());

static MQ_NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Queues in the system without CAP_SYS_RESOURCE (Linux
/// DFLT_QUEUESMAX, fs.mqueue.queues_max)
const QUEUES_MAX: u32 = 256;

/// sizeof(struct msg_msg) and sizeof(struct posix_msg_tree_node) on
/// 64-bit Linux: the per-message overhead in a queue's charge
const MSG_MSG_SIZE: u64 = 48;
const MSG_TREE_NODE_SIZE: u64 = 48;

/// The queue count (Linux mq_lock over ipc_ns->mq_queues_count); a
/// queue's bytes are charged to its creator's ucounts
/// (UCOUNT_RLIMIT_MSGQUEUE) and returned under it too, as Linux
/// mqueue_get_inode and mqueue_evict_inode do. A leaf, taken under
/// `MQ_REGISTRY` by a create and by a queue's Drop
static MQ_ACCT: Spinlock<u32> = Spinlock::new(0);

/// What a queue of `maxmsg` messages of `msgsize` bytes charges its
/// creator against RLIMIT_MSGQUEUE (Linux mqueue_get_inode's mq_bytes);
/// both positive and capped by mq_attr_ok, so the sum fits
fn mq_bytes(maxmsg: i64, msgsize: i64) -> u64 {
    let (m, s) = (maxmsg as u64, msgsize as u64);
    m * MSG_MSG_SIZE + m.min(u64::from(MQ_PRIO_MAX)) * MSG_TREE_NODE_SIZE + m * s
}

/// Charge a new queue of `bytes` to the caller's real uid's counters
/// (Linux mqueue_create_attr, mqueue_get_inode): ENOSPC past QUEUES_MAX
/// without CAP_SYS_RESOURCE, EMFILE past `limit` (the caller's
/// RLIMIT_MSGQUEUE); the charge, holding a reference to the counters
fn mq_charge(bytes: u64, limit: u64) -> Result<(UcountsRef, u64), KernelError> {
    let ucounts = crate::task::current_ucounts();
    let cap = crate::task::capable(crate::task::CAP_SYS_RESOURCE);
    let mut queues = MQ_ACCT.lock();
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
fn mq_uncharge(ucounts: &UcountsRef, bytes: u64) {
    let mut queues = MQ_ACCT.lock();
    *queues = queues.saturating_sub(1);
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
        _ => flags::O_RDWR,
    };

    if oflag & O_NONBLOCK != 0 {
        file_flags |= flags::O_NONBLOCK;
    }

    let private = try_arc(MqFile { queue, access_mode })?;
    File::new_anon(dentry, None, file_flags, &MQ_FOPS, private).alloc()
}

// ============================================================================
// Syscall Implementations
// ============================================================================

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
    let queue_name = name;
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

    // Read before the registry's spin lock
    let msgq_limit = rlimit::rlimit(rlimit::RLIMIT_MSGQUEUE);

    // Try to find or create queue
    let queue = {
        let mut registry = MQ_REGISTRY.write();

        if let Some(q) = registry.get(queue_name.as_slice()) {
            if creating && exclusive {
                return Err(KernelError::AlreadyExists);
            }
            // Check access permissions
            if !q.check_access(access_mode) {
                return Err(KernelError::PermissionDenied);
            }
            q.clone()
        } else {
            if !creating {
                return Err(KernelError::NotFound);
            }

            // Read attributes if provided (Linux mq_attr_ok)
            let (maxmsg, msgsize) = match attr_in {
                Some(attr) => mq_attr_ok(attr.mq_maxmsg, attr.mq_msgsize)?,
                None => (DFLT_MSGMAX, DFLT_MSGSIZEMAX),
            };

            let charge = mq_charge(mq_bytes(maxmsg, msgsize), msgq_limit)?;
            // A queue that cannot be made returns its charge as it drops
            let queue = try_arc(MqQueue::new(mode, maxmsg, msgsize, charge))?;

            registry.insert(queue_name.into(), queue.clone());
            queue
        }
    };

    let file = create_mq_file(queue, access_mode, oflag)?;
    let fd_flags = if oflag & O_CLOEXEC != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    fd_install(file, fd_flags)
}

/// mq_unlink - remove a message queue
pub fn sys_mq_unlink(name_ptr: UserPtr<u8>) -> KernelResult<()> {
    // Longer than NAME_MAX: ENAMETOOLONG (Linux: the lookup of the
    // name in the mqueue root)
    let name = strncpy_from_user(name_ptr.addr(), NAME_MAX + 1)?;
    validate_mq_name(&name)?;
    let queue_name = name;

    // Drop any last `Arc<MqQueue>` (which runs `deliver_removed` and
    // `mq_uncharge`) after releasing `MQ_REGISTRY.write()`.
    let removed = {
        let mut registry = MQ_REGISTRY.write();
        let q = registry
            .get(queue_name.as_slice())
            .ok_or(KernelError::NotFound)?;
        // The mqueue root's sticky bit (Linux may_delete): EPERM
        if !q.may_unlink() {
            return Err(KernelError::NotPermitted);
        }
        registry.remove(queue_name.as_slice())
    };
    drop(removed);
    Ok(())
}

/// The absolute CLOCK_REALTIME deadline of a timeout (`struct timespec
/// *`, NULL = none; EINVAL for a bad tv_nsec, EFAULT), kept on that clock
/// so it follows clock_settime (Linux do_mq_timedsend: HRTIMER_MODE_ABS)
fn mq_deadline(abs: UserPtr<[i64; 2]>) -> KernelResult<Option<u64>> {
    if abs.is_null() {
        return Ok(None);
    }
    let [sec, nsec] = abs.read()?;
    if !(0..1_000_000_000).contains(&nsec) || sec < 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(Some(crate::time::timespec_to_ns(sec, nsec)))
}

/// mq_timedsend - send a message to a queue
pub fn sys_mq_timedsend(
    mqdes: crate::task::Fd,
    msg_ptr: UserPtr<u8>,
    msg_len: usize,
    msg_prio: u32,
    abs_timeout: UserPtr<[i64; 2]>,
) -> KernelResult<()> {
    // Validate priority
    if msg_prio >= MQ_PRIO_MAX {
        return Err(KernelError::InvalidArgument);
    }
    let file = fget(mqdes)?;
    let mq_ops = mq_of(&file).ok_or(KernelError::BadFd)?;

    // Check write permission
    if mq_ops.access_mode == O_RDONLY {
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
    let deadline = mq_deadline(abs_timeout)?;
    let nonblock = (file.get_flags() & flags::O_NONBLOCK) != 0;
    mq_ops.queue.send(msg, nonblock, deadline)
}

/// mq_timedreceive - receive a message from a queue
pub fn sys_mq_timedreceive(
    mqdes: crate::task::Fd,
    msg_ptr: UserPtr<u8>,
    msg_len: usize,
    prio_ptr: UserPtr<u32>,
    abs_timeout: UserPtr<[i64; 2]>,
) -> KernelResult<usize> {
    let file = fget(mqdes)?;
    let mq_ops = mq_of(&file).ok_or(KernelError::BadFd)?;

    // Check read permission
    if mq_ops.access_mode == O_WRONLY {
        return Err(KernelError::BadFd);
    }

    // Check buffer size (msgsize is positive: mq_attr_ok)
    if msg_len < mq_ops.queue.msgsize as usize {
        return Err(KernelError::MessageTooLong);
    }

    let deadline = mq_deadline(abs_timeout)?;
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
    let kind = if sevp_ptr.is_null() {
        None
    } else {
        Some(notify_event(sevp_ptr.read()?)?)
    };
    let file = fget(mqdes)?;
    let mq_ops = mq_of(&file).ok_or(KernelError::BadFd)?;

    let current_pid = crate::task::current::current_pid();

    let Some(kind) = kind else {
        // Remove notification (only if we own it)
        let removed = {
            let mut msgs = mq_ops.queue.messages.lock();
            if msgs
                .notify
                .as_ref()
                .is_some_and(|n| u64::from(n.owner.nr()) == current_pid)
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
    let owner = u32::try_from(current_pid)
        .ok()
        .and_then(|nr| crate::task::pid::find_pid(&crate::ns::INIT_PID_NS, nr))
        .ok_or(KernelError::NoProcess)?;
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
            cookie
                .try_reserve_exact(NOTIFY_COOKIE_LEN)
                .map_err(|_| KernelError::OutOfMemory)?;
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
    // Copy newattr from user before touching the file or queue locks.
    let new_attr = if !newattr_ptr.is_null() {
        Some(newattr_ptr.read()?)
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
