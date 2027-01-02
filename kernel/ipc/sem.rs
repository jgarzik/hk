//! System V Semaphore Implementation
//!
//! Provides semaphore arrays for process synchronization with support for:
//! - Multiple semaphores per array
//! - Atomic multi-semaphore operations
//! - Blocking with optional timeout
//! - Automatic undo on process exit (SEM_UNDO)

use crate::util::kalloc::try_arc;
use crate::util::kmem::TryReserveExt;
use crate::util::list::{ArcList, Link, List};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::marker::PhantomPinned;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering, fence};

use crate::ipc::util::{
    IPC_PERM_READ, IPC_PERM_WRITE, IpcObject, IpcOps, KernIpcPerm, StatKind, ipc_checkperm, ipcget,
};
use crate::ipc::{
    IPC_64, IPC_INFO, IPC_NOWAIT, IPC_RMID, IPC_SET, IPC_STAT, IpcNamespace, Sembuf, Semid64Ds,
    current_ipc_ns,
};
use crate::sync::Spinlock;
use crate::task::pid::{Pid, current_tgid_pid};
use crate::task::sched::SleepState;
use crate::task::sched::wake_q::WakeQ;
use crate::task::{Cred, Gid, Task, Uid};
use crate::time::hrtimer::{HrClock, WakeReason, sleep_until_woken};
use crate::time::uapi::LinuxTimespec;
use crate::time::{ClockId, realtime_secs};
use crate::uaccess::{UserPtr, UserSlice};
use crate::util::error::{KernelError, KernelResult};

// Semaphore Constants

/// Undo operation on exit
const SEM_UNDO: i16 = 0x1000;

/// semctl commands
const GETPID: i32 = 11;
const GETVAL: i32 = 12;
const GETALL: i32 = 13;
const GETNCNT: i32 = 14;
const GETZCNT: i32 = 15;
const SETVAL: i32 = 16;
const SETALL: i32 = 17;
const SEM_STAT: i32 = 18;
const SEM_INFO: i32 = 19;
const SEM_STAT_ANY: i32 = 20;

/// Maximum semaphore value
const SEMVMX: i32 = 32767;
/// Legacy `SEMUSZ` (`sizeof(struct sem_undo)` in Linux uapi)
const SEMUSZ: i32 = 20;

/// Semaphore limits and usage summary (Linux `struct seminfo` for
/// `IPC_INFO` / `SEM_INFO`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SemInfo {
    semmap: i32,
    semmni: i32,
    semmns: i32,
    semmnu: i32,
    semmsl: i32,
    semopm: i32,
    semume: i32,
    semusz: i32,
    semvmx: i32,
    semaem: i32,
}
crate::pod!(SemInfo {
    semmap,
    semmni,
    semmns,
    semmnu,
    semmsl,
    semopm,
    semume,
    semusz,
    semvmx,
    semaem
});
const _: () = assert!(core::mem::size_of::<SemInfo>() == 40);

// Semaphore Structures and locking (Linux ipc/sem.c sem_lock)
//
// Two lock levels, as Linux:
// - each semaphore's `SemSlot.lock` (Linux sem->lock) covers its value,
//   sempid, otime, its single-operation waiters and every undo
//   structure's adjustment of it: a semop of one operation takes only
//   that lock, so different semaphores of one array do not contend;
// - `SemArray.global` (Linux sem_perm.lock) covers the multi-operation
//   waiters, `complex_count`, ctime and the array's undo structures
//   (`list_id`), and in complex mode every semaphore's data.
// Complex mode (`use_global_lock` != 0, Linux complex_mode with its
// hysteresis): a multi-operation semop, semctl, exit and removal take
// the global lock, set the flag and take and drop every semaphore lock,
// which waits out the single-operation holders; a single operation that
// then finds the flag set takes the global lock instead. The flag stays
// set while multi-operation waiters exist and for
// USE_GLOBAL_LOCK_HYSTERESIS further global holds, then is cleared with
// release; the fast path rechecks it with acquire after its semaphore
// lock (Linux SEM_BARRIER_1).
//
// Waiters are on-stack `SemQueue`s on intrusive lists (Linux
// pending_alter / pending_const, per semaphore and per array): queueing,
// completing and moving them allocates nothing.

/// Global holds before complex mode is left (Linux
/// USE_GLOBAL_LOCK_HYSTERESIS)
const USE_GLOBAL_LOCK_HYSTERESIS: u32 = 10;

/// `SemQueue.status` until a waker completes it (Linux -EINTR)
const WAITING: i32 = -1;

/// A sleeping semop (Linux struct sem_queue), pinned on its sleeper's
/// stack and linked on one pending list of its array
///
/// A waker completes it under the array's locks: it unlinks it, queues
/// the sleeper on its `WakeQ`, then stores `status` (Release) as its
/// last touch, since the sleeper may return as soon as it sees the
/// status (Acquire) and its stack frame goes. A sleeper that gives up
/// (timeout, signal, removal) unlinks it itself under the locks before
/// it returns.
struct SemQueue {
    link: Link,
    /// The sleeping task (alive while the entry is queued)
    sleeper: *const Task,
    /// Counted thread-group `Pid` recorded as `sempid` when it completes
    /// (Linux `sem_queue.pid`, translated with `Pid::vnr` on `GETPID` even
    /// after the writer exits)
    pid: Option<Arc<Pid>>,
    /// Operations to perform
    sops: Vec<Sembuf>,
    /// Does this alter semaphore values?
    alter: bool,
    /// The caller's undo structure for this array (SEM_UNDO)
    undo: Option<Arc<SemUndo>>,
    /// Index in `sops` of the operation it waits on (Linux q->blocking,
    /// for GETNCNT/GETZCNT): written and read under the array's locks
    /// (an atomic only so the entry is `Sync`)
    blocking: AtomicUsize,
    /// `WAITING`, then the result: 0 or a `KernelError` code
    status: AtomicI32,
    _pin: PhantomPinned,
}

// SAFETY: wakers use the entry under the array's locks (the link,
// `blocking`) or through `status`; `sleeper` is only dereferenced while
// the entry is queued, when the task is alive in semop
unsafe impl Sync for SemQueue {}
// SAFETY: as above
unsafe impl Send for SemQueue {}

crate::adapter!(QueueA, SemQueue, link);

impl Drop for SemQueue {
    /// Every exit path unlinks it first (or a waker did): a linked entry
    /// leaving would leave a dangling pointer on its list
    fn drop(&mut self) {
        assert!(!self.link.is_linked(), "semop queue entry still linked");
    }
}

/// The status word for `r`
fn status_code(r: KernelResult<()>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// The result a status word holds; a completed semop fails only with
/// these (perform_atomic_semop, freeary)
fn status_result(code: i32) -> KernelResult<()> {
    const ERRS: [KernelError; 3] = [
        KernelError::WouldBlock,
        KernelError::Range,
        KernelError::IdentifierRemoved,
    ];
    if code == 0 {
        return Ok(());
    }
    let e = ERRS.into_iter().find(|&e| e as i32 == code);
    Err(e.expect("semop status"))
}

/// Complete `q` with `r` (Linux wake_up_sem_queue_prepare): a
/// reference to its sleeper first (it may return once the status is
/// set), the status store (the last touch of `q`), then the sleeper on
/// `wq` (wake_q_add_safe: the claim after the condition store, so a
/// wakeup another queue owes it comes after the store)
///
/// # Safety
/// - `q` was just unlinked from a pending list under the array's locks,
///   which the caller still holds, and its status is unset.
unsafe fn complete(q: *const SemQueue, r: KernelResult<()>, wq: &mut WakeQ) {
    // SAFETY: unlinked under the locks with its status unset: its sleeper
    // has not returned (the caller)
    let q = unsafe { &*q };
    // SAFETY: the sleeper is in semop until it sees the status
    let t = crate::task::tasklist::task_ref(unsafe { &*q.sleeper });
    q.status.store(status_code(r), Ordering::Release);
    wq.add_safe(t);
}

/// One semaphore's state (Linux struct sem)
struct PerSem {
    val: i32,
    /// Last modifier's counted thread-group `Pid` (Linux `sem->sempid`,
    /// translated to the reader's PID namespace via `Pid::vnr` on `GETPID`,
    /// surviving writer exit)
    pid: Option<Arc<Pid>>,
    /// Last semop on it (Linux sem_otime; IPC_STAT reports the latest)
    otime: i64,
    /// Single-operation waiters that alter it, oldest first; they move
    /// to the array's list while multi-operation waiters exist (Linux
    /// pending_alter, merge_queues)
    pending_alter: List<QueueA>,
    /// Single-operation waits for zero (Linux pending_const)
    pending_const: List<QueueA>,
}

impl PerSem {
    const fn new() -> Self {
        Self {
            val: 0,
            pid: None,
            otime: 0,
            pending_alter: List::new(),
            pending_const: List::new(),
        }
    }

    /// Update `self.pid` under `SemLock` without dropping an old `Arc<Pid>`
    /// (and potentially its `PidNamespace`) inline under the spinlock.
    fn set_pid(&mut self, pid: Option<&Arc<Pid>>) {
        let same = match (&self.pid, pid) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if same {
            return;
        }
        if let Some(old) = core::mem::replace(&mut self.pid, pid.cloned()) {
            crate::sync::rcu::put_rcu(old);
        }
    }
}

/// A semaphore and its lock; `data` is reached only through `SemLock`
struct SemSlot {
    lock: Spinlock<()>,
    data: UnsafeCell<PerSem>,
}

// SAFETY: `data` is only accessed through a `SemLock`, which holds this
// slot's `lock` or the array's global lock in complex mode (see above):
// one context at a time.
unsafe impl Sync for SemSlot {}

/// The array-wide state (under `SemArray.global`)
struct GlobalState {
    /// Multi-operation alter waiters, and single-operation ones while
    /// any multi-operation waiter exists (Linux sma->pending_alter)
    pending_alter: List<QueueA>,
    /// Multi-operation waits for zero (Linux sma->pending_const)
    pending_const: List<QueueA>,
    /// Multi-operation waiters queued (Linux complex_count)
    complex_count: usize,
    /// The undo structures of this array (Linux sma->list_id)
    list_id: ArcList<UndoIdA>,
}

/// Semaphore array
pub struct SemArray {
    /// IPC permissions and ID
    pub perm: KernIpcPerm,
    /// Number of semaphores
    pub nsems: u32,
    /// The semaphores
    sems: Vec<SemSlot>,
    /// Linux sem_perm.lock
    global: Spinlock<GlobalState>,
    /// Complex mode (Linux use_global_lock): written under `global`,
    /// read by the single-operation fast path without it
    use_global_lock: AtomicU32,
    /// Weak namespace reference (avoids `IpcNamespace <-> SemArray` Arc cycle)
    ns: alloc::sync::Weak<IpcNamespace>,
}

/// A pending list: one semaphore's or the array's
#[derive(Clone, Copy)]
enum Pending {
    Sem(usize),
    Array,
}

/// The array locked for an operation: one semaphore (fast path) or the
/// whole array (complex mode)
enum SemLock<'a> {
    One {
        arr: &'a SemArray,
        n: usize,
        _g: crate::sync::SpinlockGuard<'a, ()>,
    },
    All {
        arr: &'a SemArray,
        g: crate::sync::SpinlockGuard<'a, GlobalState>,
    },
}

impl<'a> SemLock<'a> {
    /// The array, checking that semaphore `n` is covered
    fn covering(&self, n: usize) -> &'a SemArray {
        match self {
            SemLock::One { arr, n: held, .. } => {
                assert_eq!(n, *held, "semaphore {} not locked", n);
                arr
            }
            SemLock::All { arr, .. } => arr,
        }
    }

    fn arr(&self) -> &'a SemArray {
        match self {
            SemLock::One { arr, .. } | SemLock::All { arr, .. } => arr,
        }
    }

    /// Semaphore `n`'s state: the one locked, or any in complex mode
    fn sem(&mut self, n: usize) -> &mut PerSem {
        let arr = self.covering(n);
        // SAFETY: `One` holds semaphore n's lock and saw complex mode off
        // after taking it, so no global holder touches it; `All` holds
        // the global lock in complex mode, which waited out every
        // single-semaphore holder and keeps new ones out. `&mut self`
        // makes the reference unique.
        unsafe { &mut *arr.sems[n].data.get() }
    }

    /// `un`'s adjustment of semaphore `n` (Linux un->semadj[n]), under
    /// that semaphore's lock as its value is
    fn adj<'s>(&'s mut self, un: &'s SemUndo, n: usize) -> &'s mut i16 {
        let arr = self.covering(n);
        debug_assert!(core::ptr::eq(un.sma.as_ptr(), arr));
        // SAFETY: as in `sem`: semaphore n of `un`'s owning array is locked
        // for this context alone, and `&mut self` makes the reference unique
        unsafe { &mut *un.semadj[n].get() }
    }

    /// Zero every undo structure's adjustment of semaphore `n`, or of
    /// all semaphores (Linux SETVAL, SETALL over sma->list_id); complex
    /// mode only
    fn clear_adj(&mut self, n: Option<usize>) {
        let SemLock::All { g, .. } = self else {
            panic!("clear_adj outside complex mode");
        };
        for un in g.list_id.iter() {
            let cells = match n {
                Some(n) => &un.semadj[n..=n],
                None => &un.semadj[..],
            };
            for c in cells {
                // SAFETY: complex mode under the global lock covers every
                // semaphore, so every adjustment
                unsafe { *c.get() = 0 };
            }
        }
    }

    /// The array-wide state (complex mode only)
    fn global(&mut self) -> Option<&mut GlobalState> {
        match self {
            SemLock::All { g, .. } => Some(g),
            SemLock::One { .. } => None,
        }
    }

    /// Multi-operation waiters (none can exist outside complex mode)
    fn complex_count(&mut self) -> usize {
        self.global().map_or(0, |g| g.complex_count)
    }

    /// A pending list; the array's are empty outside complex mode and
    /// not reachable there
    fn list(&mut self, at: Pending, alter: bool) -> Option<&mut List<QueueA>> {
        let (a, c) = match at {
            Pending::Sem(n) => {
                let s = self.sem(n);
                (&mut s.pending_alter, &mut s.pending_const)
            }
            Pending::Array => {
                let g = self.global()?;
                (&mut g.pending_alter, &mut g.pending_const)
            }
        };
        Some(if alter { a } else { c })
    }

    /// Take a pending list out, to walk it while changing the array
    fn take(&mut self, at: Pending, alter: bool) -> List<QueueA> {
        self.list(at, alter)
            .map_or_else(List::new, |l| core::mem::replace(l, List::new()))
    }

    /// Put back a list `take` gave (nothing was queued there meanwhile)
    fn put(&mut self, at: Pending, alter: bool, list: List<QueueA>) {
        match self.list(at, alter) {
            Some(l) => {
                assert!(l.is_empty(), "semop list changed while taken");
                *l = list;
            }
            None => assert!(list.is_empty(), "array list outside complex mode"),
        }
    }
}

impl Drop for SemLock<'_> {
    /// Linux sem_unlock: the global holder moves single-operation alter
    /// waiters back once no multi-operation one is left (unmerge_queues)
    /// and counts down complex mode (complexmode_tryleave)
    fn drop(&mut self) {
        let SemLock::All { arr, g } = self else {
            return;
        };
        if g.complex_count != 0 {
            return;
        }
        let mut cur = g.pending_alter.cursor_front_mut();
        while let Some(q_ref) = cur.current() {
            let n = q_ref.sops[0].sem_num as usize;
            let q = cur.remove_current().expect("cursor at current");
            // SAFETY: complex mode, under the global lock (as `sem`)
            let s = unsafe { &mut *arr.sems[n].data.get() };
            // SAFETY: live, and just taken off its only list
            unsafe { s.pending_alter.push_back(q) };
        }
        let u = arr.use_global_lock.load(Ordering::Relaxed);
        if u == 1 {
            arr.use_global_lock.store(0, Ordering::Release);
        } else if u > 1 {
            arr.use_global_lock.store(u - 1, Ordering::Relaxed);
        }
    }
}

/// What became of a semop's operations that did not fail
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Semop {
    /// Applied, all of them
    Done,
    /// One would block; none applied
    Blocks,
}

/// Apply `sops` in order, all or nothing (Linux
/// perform_atomic_semop_slow, which also sums repeated operations on one
/// semaphore): Done when applied (sempid and otime updated), Blocks when
/// an operation would block (`blocking` is its index), or an error
/// (WouldBlock for a blocking operation with IPC_NOWAIT, Range above
/// SEMVMX or past the adjustment range). A SEM_UNDO operation also
/// changes `un`'s adjustment by its negative. Undone on anything but
/// Done.
fn perform_atomic_semop(
    l: &mut SemLock<'_>,
    sops: &[Sembuf],
    pid: Option<&Arc<Pid>>,
    un: Option<&SemUndo>,
    blocking: &mut usize,
) -> KernelResult<Semop> {
    let undo_of = |sop: &Sembuf| un.filter(|_| sop.sem_flg & SEM_UNDO != 0);
    for (n, sop) in sops.iter().enumerate() {
        let i = sop.sem_num as usize;
        let cur = l.sem(i).val;
        let result = cur + i32::from(sop.sem_op);
        let r = if (sop.sem_op == 0 && cur != 0) || result < 0 {
            *blocking = n;
            if sop.sem_flg & IPC_NOWAIT as i16 != 0 {
                Err(KernelError::WouldBlock)
            } else {
                Ok(Semop::Blocks)
            }
        } else if result > SEMVMX {
            Err(KernelError::Range)
        } else if let Some(un) = undo_of(sop) {
            // The adjustment must stay in -SEMAEM-1..=SEMAEM
            let adj = l.adj(un, i);
            match i16::try_from(i32::from(*adj) - i32::from(sop.sem_op)) {
                Ok(v) => {
                    *adj = v;
                    l.sem(i).val = result;
                    continue;
                }
                Err(_) => Err(KernelError::Range),
            }
        } else {
            l.sem(i).val = result;
            continue;
        };
        for done in sops[..n].iter().rev() {
            let i = done.sem_num as usize;
            l.sem(i).val -= i32::from(done.sem_op);
            if let Some(un) = undo_of(done) {
                *l.adj(un, i) += done.sem_op;
            }
        }
        return r;
    }
    let now = realtime_secs();
    for sop in sops {
        let s = l.sem(sop.sem_num as usize);
        s.set_pid(pid);
        s.otime = now;
    }
    Ok(Semop::Done)
}

/// Retry `q` (a linked entry); its blocking index is updated if it
/// still blocks
fn retry(l: &mut SemLock<'_>, q: &SemQueue) -> KernelResult<Semop> {
    let mut blocking = 0;
    let r = perform_atomic_semop(l, &q.sops, q.pid.as_ref(), q.undo.as_deref(), &mut blocking);
    if r == Ok(Semop::Blocks) {
        q.blocking.store(blocking, Ordering::Relaxed);
    }
    r
}

/// A waker took `q` off a list it walks (Linux unlink_queue's count)
fn unlinked(l: &mut SemLock<'_>, q: &SemQueue) {
    if q.sops.len() > 1 {
        l.global().expect("complex mode").complex_count -= 1;
    }
}

/// Complete the waits for zero on list `at` that can proceed (Linux
/// wake_const_ops): true if one completed
fn wake_const_ops(l: &mut SemLock<'_>, at: Pending, wq: &mut WakeQ) -> bool {
    let mut list = l.take(at, false);
    let mut done = false;
    let mut cur = list.cursor_front_mut();
    while let Some(q) = cur.current() {
        let r = retry(l, q);
        if r == Ok(Semop::Blocks) {
            cur.move_next();
            continue;
        }
        unlinked(l, q);
        done |= r.is_ok();
        let p = cur.remove_current().expect("cursor at current");
        // SAFETY: just unlinked, under the locks
        unsafe { complete(p, r.map(|_| ()), wq) };
    }
    l.put(at, false, list);
    done
}

/// After values changed: the waits for zero on the semaphores that
/// reached zero, then the array's if any did (Linux
/// do_smart_wakeup_zero); `sops` None means any semaphore may have
fn do_smart_wakeup_zero(l: &mut SemLock<'_>, sops: Option<&[Sembuf]>, wq: &mut WakeQ) {
    let mut zero = false;
    let mut each = |l: &mut SemLock<'_>, n: usize| {
        if l.sem(n).val == 0 {
            zero = true;
            wake_const_ops(l, Pending::Sem(n), wq);
        }
    };
    match sops {
        Some(sops) => sops.iter().for_each(|s| each(l, s.sem_num as usize)),
        None => (0..l.arr().nsems as usize).for_each(|n| each(l, n)),
    }
    if zero {
        wake_const_ops(l, Pending::Array, wq);
    }
}

/// Complete the alter waiters on list `at` that can proceed, oldest
/// first (Linux update_queue): one that completed may let older ones
/// run, so the walk restarts after a multi-operation one or while the
/// array's list has entries (check_restart)
fn update_queue(l: &mut SemLock<'_>, at: Pending, wq: &mut WakeQ) {
    let mut list = l.take(at, true);
    let mut cur = list.cursor_front_mut();
    while let Some(q) = cur.current() {
        // A semaphore at zero lets no decrement through (and single
        // increments never wait)
        if let Pending::Sem(n) = at
            && l.sem(n).val == 0
        {
            break;
        }
        let r = retry(l, q);
        if r == Ok(Semop::Blocks) {
            cur.move_next();
            continue;
        }
        unlinked(l, q);
        let multi = q.sops.len() > 1;
        if r.is_ok() {
            // `list` is taken out of `l` and `do_smart_wakeup_zero` only
            // touches `pending_const` lists, never `at`'s alter list.
            do_smart_wakeup_zero(l, Some(&q.sops), wq);
        }
        let p = cur.remove_current().expect("cursor at current");
        let restart = r.is_ok() && (multi || matches!(at, Pending::Array) && !cur.is_list_empty());
        // SAFETY: just unlinked, under the locks; `q` is not used
        // after this
        unsafe { complete(p, r.map(|_| ()), wq) };
        if restart {
            cur.reset();
        }
    }
    l.put(at, true, list);
}

/// After a change: complete what can proceed now (Linux
/// do_smart_update): the waits for zero, then the array's alter list if
/// it has entries, else the lists of the semaphores `sops` increased
/// (all of them for None). Single-operation waiters only exist for the
/// semaphore a fast-path holder locked.
fn do_smart_update(l: &mut SemLock<'_>, sops: Option<&[Sembuf]>, wq: &mut WakeQ) {
    do_smart_wakeup_zero(l, sops, wq);
    if l.list(Pending::Array, true).is_some_and(|q| !q.is_empty()) {
        update_queue(l, Pending::Array, wq);
        return;
    }
    match sops {
        Some(sops) => {
            for s in sops.iter().filter(|s| s.sem_op > 0) {
                update_queue(l, Pending::Sem(s.sem_num as usize), wq);
            }
        }
        None => {
            for n in 0..l.arr().nsems as usize {
                update_queue(l, Pending::Sem(n), wq);
            }
        }
    }
}

/// Single-operation alter waiters join the array's list ahead of a
/// first multi-operation waiter (Linux merge_queues, which splices each
/// semaphore's list onto the head in index order)
fn merge_queues(l: &mut SemLock<'_>) {
    for n in (0..l.arr().nsems as usize).rev() {
        let mut q = l.take(Pending::Sem(n), true);
        let g = l.global().expect("complex mode");
        g.pending_alter.append(&mut q);
    }
}

/// Queue `q` for its sleep (Linux do_semtimedop): a single operation on
/// its semaphore's list, unless it alters while multi-operation waiters
/// exist; multi-operation ones on the array's
fn queue(l: &mut SemLock<'_>, q: &SemQueue) {
    let at = if q.sops.len() > 1 {
        if l.complex_count() == 0 {
            merge_queues(l);
        }
        l.global().expect("complex mode").complex_count += 1;
        Pending::Array
    } else if q.alter && l.complex_count() != 0 {
        Pending::Array
    } else {
        Pending::Sem(q.sops[0].sem_num as usize)
    };
    let list = l.list(at, q.alter).expect("queue list");
    // SAFETY: pinned on the sleeper's stack until unlinked (by a waker,
    // or by the sleeper before it returns)
    unsafe { list.push_back(q) };
}

/// Take a waiter that gave up off its list (Linux unlink_queue): a
/// single alter operation is on the array's list exactly while
/// multi-operation waiters exist (merge_queues on the first; the last
/// holder of complex mode moves it back, unmerge_queues)
fn unlink_queue(l: &mut SemLock<'_>, q: &SemQueue) {
    let multi = q.sops.len() > 1;
    let at = if multi || q.alter && l.complex_count() != 0 {
        Pending::Array
    } else {
        Pending::Sem(q.sops[0].sem_num as usize)
    };
    let list = l.list(at, q.alter).expect("queue list");
    debug_assert!(list.iter().any(|e| core::ptr::eq(e, q)));
    // SAFETY: on `list` (above)
    unsafe { list.remove(q) };
    if multi {
        l.global().expect("complex mode").complex_count -= 1;
    }
}

impl SemArray {
    /// Create a new semaphore array
    pub fn new(
        key: i32,
        nsems: u32,
        mode: u16,
        ns: Arc<IpcNamespace>,
        cred: &Cred,
    ) -> KernelResult<Arc<Self>> {
        let mut sems = Vec::new();
        sems.ktry_reserve_exact(nsems as usize)?;
        for _ in 0..nsems {
            sems.push(SemSlot {
                lock: Spinlock::new(()),
                data: UnsafeCell::new(PerSem::new()),
            });
        }
        try_arc(Self {
            perm: KernIpcPerm::new(key, mode, cred),
            nsems,
            sems,
            global: Spinlock::new(GlobalState {
                pending_alter: List::new(),
                pending_const: List::new(),
                complex_count: 0,
                list_id: ArcList::new(),
            }),
            use_global_lock: AtomicU32::new(0),
            ns: Arc::downgrade(&ns),
        })
    }

    /// The whole array, in complex mode (Linux sem_lock for nsops != 1
    /// and semctl: complexmode_enter)
    fn lock_all(&self) -> SemLock<'_> {
        let g = self.global.lock();
        if self.use_global_lock.load(Ordering::Relaxed) == 0 {
            self.use_global_lock
                .store(USE_GLOBAL_LOCK_HYSTERESIS, Ordering::SeqCst);
            // Dekker barrier (Linux complexmode_enter smp_mb): ensure
            // `use_global_lock != 0` is visible before observing any
            // `sems[i].lock` on weakly ordered architectures (AArch64).
            fence(Ordering::SeqCst);
            // Wait out every single-semaphore holder
            for s in &self.sems {
                drop(s.lock.lock());
            }
        } else {
            self.use_global_lock
                .store(USE_GLOBAL_LOCK_HYSTERESIS, Ordering::Relaxed);
        }
        SemLock::All { arr: self, g }
    }

    /// The locks `sops` need (Linux sem_lock): a single operation takes
    /// only its semaphore's lock unless complex mode is on
    fn lock_for(&self, sops: &[Sembuf]) -> SemLock<'_> {
        if sops.len() != 1 {
            return self.lock_all();
        }
        let n = sops[0].sem_num as usize;
        if self.use_global_lock.load(Ordering::Acquire) == 0 {
            let g = self.sems[n].lock.lock();
            // Dekker barrier (Linux sem_lock smp_mb__after_spinlock): ensure
            // the store acquiring `sems[n].lock` is globally visible before
            // re-reading `use_global_lock` on AArch64.
            fence(Ordering::SeqCst);
            // Pairs with the release that leaves complex mode
            if self.use_global_lock.load(Ordering::Acquire) == 0 {
                return SemLock::One {
                    arr: self,
                    n,
                    _g: g,
                };
            }
        }
        let gl = self.global.lock();
        if self.use_global_lock.load(Ordering::Relaxed) == 0 {
            // Left complex mode meanwhile: down to the semaphore's lock
            let g = self.sems[n].lock.lock();
            drop(gl);
            return SemLock::One {
                arr: self,
                n,
                _g: g,
            };
        }
        SemLock::All { arr: self, g: gl }
    }

    /// `lock_all`, or EIDRM once removed (Linux ipc_valid_object)
    fn lock_valid(&self) -> KernelResult<SemLock<'_>> {
        let l = self.lock_all();
        if self.perm.is_deleted() {
            return Err(KernelError::IdentifierRemoved);
        }
        Ok(l)
    }

    /// After a change under `l`: complete what can proceed, then (after
    /// the unlock) wake the sleepers
    fn unlock_and_wake(&self, mut l: SemLock<'_>, sops: Option<&[Sembuf]>) {
        let mut wq = WakeQ::new();
        do_smart_update(&mut l, sops, &mut wq);
        drop(l);
        wq.wake();
    }

    /// Fill semid64_ds structure for IPC_STAT (complex mode)
    fn fill_semid64_ds(&self, l: &mut SemLock<'_>, ds: &mut Semid64Ds) {
        ds.sem_ctime = self.perm.fill_ipc64_perm(&mut ds.sem_perm);
        ds.sem_otime = (0..self.nsems as usize)
            .map(|i| l.sem(i).otime)
            .max()
            .unwrap_or(0);
        ds.sem_nsems = u64::from(self.nsems);
        ds.__unused3 = 0;
        ds.__unused4 = 0;
    }
}

impl IpcObject for SemArray {
    fn perm(&self) -> &KernIpcPerm {
        &self.perm
    }

    /// Linux freeary: the undo structures leave both their lists (and
    /// are freed after the lock), every waiter fails with EIDRM
    fn destroy(&self) {
        let mut wq = WakeQ::new();
        let mut dead = ArcList::<UndoIdA>::new();
        // Drain undo structures in bounded stack batches so any upgraded
        // `Arc<SemUndoList>` is always dropped outside `SemArray.global`
        // without allocating under the spinlock.
        loop {
            let mut ulps: [Option<Arc<SemUndoList>>; 16] = [const { None }; 16];
            let mut n_ulps = 0usize;
            let more = {
                let mut l = self.lock_all();
                let g = l.global().expect("complex mode");
                while n_ulps < ulps.len() {
                    let Some(un) = g.list_id.pop_front() else {
                        break;
                    };
                    if let Some(ulp) = un.unlink_proc() {
                        ulps[n_ulps] = Some(ulp);
                        n_ulps += 1;
                    }
                    dead.push_back(un);
                }
                if !g.list_id.is_empty() {
                    true
                } else {
                    g.complex_count = 0;
                    let eidrm = Err(KernelError::IdentifierRemoved);
                    let lists = (0..self.nsems as usize)
                        .map(Pending::Sem)
                        .chain([Pending::Array]);
                    for at in lists {
                        for alter in [true, false] {
                            let list = l.list(at, alter).expect("complex mode");
                            while let Some(q) = list.pop_front() {
                                // SAFETY: just unlinked, under the locks
                                unsafe { complete(q, eidrm, &mut wq) };
                            }
                        }
                    }
                    false
                }
            };
            drop(ulps);
            if !more {
                break;
            }
            crate::task::sched::cond_resched();
        }
        drop(dead);
        wq.wake();
        if let Some(ns) = self.ns.upgrade() {
            ns.used_sems.fetch_sub(self.nsems, Ordering::Relaxed);
        }
    }
}

// Syscalls

/// semget - get semaphore set
pub fn sys_semget(key: i32, nsems: i32, semflg: i32) -> KernelResult<i32> {
    let ns = current_ipc_ns();

    // Validate nsems
    if nsems < 0 || nsems > ns.sem_ctls[0] {
        return Err(KernelError::InvalidArgument);
    }

    let nsems_u32 = nsems as u32;
    let ns_clone = ns.clone();

    let ns_added = ns.clone();
    let ops = IpcOps {
        // Linux newary: EINVAL for no semaphores, ENOSPC past SEMMNS
        new: move |k, mode, cred| {
            if nsems_u32 == 0 {
                return Err(KernelError::InvalidArgument);
            }
            let used = u64::from(ns_clone.used_sems.load(Ordering::Relaxed));
            if used + u64::from(nsems_u32) > ns_clone.sem_ctls[1] as u64 {
                return Err(KernelError::NoSpace);
            }
            SemArray::new(k, nsems_u32, mode, ns_clone.clone(), cred)
        },
        // Linux sem_more_checks
        more_checks: |sem: &SemArray| {
            if nsems_u32 > sem.nsems {
                return Err(KernelError::InvalidArgument);
            }
            Ok(())
        },
        added: move |sem: &SemArray| {
            ns_added.used_sems.fetch_add(sem.nsems, Ordering::Relaxed);
        },
    };
    crate::task::with_current_cred(|cred| {
        ipcget(ns.sem_ids(), key, semflg, ns.sem_ctls[3] as u32, cred, ops)
    })
}

/// semop - semaphore operations
pub fn sys_semop(semid: i32, sops_ptr: UserPtr<Sembuf>, nsops: usize) -> KernelResult<i32> {
    sys_semtimedop(semid, sops_ptr, nsops, UserPtr::new(0))
}

/// semtimedop - semaphore operations with timeout (a null
/// `timeout_ptr` waits without limit)
pub fn sys_semtimedop(
    semid: i32,
    sops_ptr: UserPtr<Sembuf>,
    nsops: usize,
    timeout_ptr: UserPtr<LinuxTimespec>,
) -> KernelResult<i32> {
    let ns = current_ipc_ns();
    let einval = KernelError::InvalidArgument;

    // Linux order: the timeout is copied in, then nsops (E2BIG, EINVAL),
    // the operations, semid and the timeout's validity
    let ts = LinuxTimespec::read_user_opt(timeout_ptr)?;
    if nsops > ns.sem_ctls[2] as usize {
        return Err(KernelError::ArgListTooLong);
    }
    if nsops == 0 {
        return Err(einval);
    }
    let mut sops = crate::util::kmem::try_vec(nsops, Sembuf::default())?;
    // At most SEMOPM operations: the size cannot overflow
    let mut r = UserSlice::new(sops_ptr.addr(), nsops * core::mem::size_of::<Sembuf>()).reader();
    for sop in sops.iter_mut() {
        *sop = r.read()?;
    }
    if semid < 0 {
        return Err(einval);
    }
    // A relative timeout on CLOCK_MONOTONIC (Linux ktime_get() + timeout)
    let deadline_ns = ts
        .map(|ts| ts.to_rel_deadline(ClockId::Monotonic))
        .transpose()?;

    let max = sops.iter().map(|s| u32::from(s.sem_num)).max().unwrap_or(0);
    let has_undo = sops.iter().any(|s| s.sem_flg & SEM_UNDO != 0);
    let alter = sops.iter().any(|s| s.sem_op != 0);

    let sem_array_ref = ns.sem_ids().find_by_id(semid).ok_or(einval)?;
    let sem_array: &SemArray = &sem_array_ref;
    if max >= sem_array.nsems {
        return Err(KernelError::FileTooLarge);
    }
    let access = if alter { IPC_PERM_WRITE } else { IPC_PERM_READ };
    crate::task::with_current_cred(|cred| ipc_checkperm(&sem_array.perm, access, cred))?;

    // The caller's undo structure for this array, made before the lock
    // (Linux find_alloc_undo)
    let un = if has_undo {
        let ulp = get_or_create_undo_list(&crate::task::current::current())?;
        Some(find_alloc_undo(&ulp, &sem_array_ref, semid)?)
    } else {
        None
    };
    let pid = current_tgid_pid();
    let mut wq = WakeQ::new();
    let mut l = sem_array.lock_for(&sops);
    if sem_array.perm.is_deleted() {
        return Err(KernelError::IdentifierRemoved);
    }
    // Removed and its id given again since find_alloc_undo (Linux
    // un->semid == -1)
    if un.as_ref().is_some_and(|u| u.semid() == -1) {
        return Err(KernelError::IdentifierRemoved);
    }
    let mut blocking = 0;
    let r = perform_atomic_semop(&mut l, &sops, pid.as_ref(), un.as_deref(), &mut blocking);
    if r != Ok(Semop::Blocks) {
        if r == Ok(Semop::Done) && alter {
            do_smart_update(&mut l, Some(&sops), &mut wq);
        }
        return r.map(|_| 0);
    }

    // Would block: queue it and sleep (Linux: the status is -EINTR until
    // a waker completes the operation)
    let q = core::pin::pin!(SemQueue {
        link: Link::new(),
        sleeper: &raw const *crate::task::current::current(),
        pid,
        sops,
        alter,
        undo: un,
        blocking: AtomicUsize::new(blocking),
        status: AtomicI32::new(WAITING),
        _pin: PhantomPinned,
    });
    let q: &SemQueue = &q;
    queue(&mut l, q);
    drop(l);
    loop {
        let why = sleep_until_woken(
            || q.status.load(Ordering::Acquire) != WAITING,
            deadline_ns,
            HrClock::Monotonic,
            SleepState::Interruptible,
        );
        let st = q.status.load(Ordering::Acquire);
        if st != WAITING {
            return status_result(st).map(|()| 0);
        }
        // Not completed: recheck under the locks, where a waker may have
        // completed it meanwhile; else it unlinks itself
        let mut l = sem_array.lock_for(&q.sops);
        let st = q.status.load(Ordering::Acquire);
        if st != WAITING {
            return status_result(st).map(|()| 0);
        }
        let err = if sem_array.perm.is_deleted() {
            KernelError::IdentifierRemoved
        } else {
            match why {
                WakeReason::Woken => continue,
                WakeReason::Timeout => KernelError::WouldBlock,
                WakeReason::Signal => KernelError::Interrupted,
            }
        };
        unlink_queue(&mut l, q);
        return Err(err);
    }
}

/// The waiters blocked on semaphore `n`: decrements, or waits for zero
/// (Linux count_semcnt): all of its own lists' (each waits on it
/// alone), and those of the array's whose blocking operation is on it
/// (check_qop)
fn count_semcnt(l: &mut SemLock<'_>, n: usize, zero: bool) -> usize {
    let mut cnt = l.list(Pending::Sem(n), !zero).map_or(0, |q| q.len());
    let check_qop = |q: &SemQueue| {
        let op = &q.sops[q.blocking.load(Ordering::Relaxed)];
        usize::from(op.sem_num) == n && if zero { op.sem_op == 0 } else { op.sem_op < 0 }
    };
    let lists: &[bool] = if zero { &[true, false] } else { &[true] };
    for &alter in lists {
        if let Some(q) = l.list(Pending::Array, alter) {
            cnt += q.iter().filter(|q| check_qop(q)).count();
        }
    }
    cnt
}

/// semctl - semaphore control
pub fn sys_semctl(semid: i32, semnum: i32, cmd: i32, arg: u64) -> KernelResult<i32> {
    let ns = current_ipc_ns();
    crate::task::with_current_cred(|cred| semctl_in(&ns, semid, semnum, cmd, arg, cred))
}

fn semctl_in(
    ns: &IpcNamespace,
    semid: i32,
    semnum: i32,
    cmd: i32,
    arg: u64,
    cred: &Cred,
) -> KernelResult<i32> {
    let cmd_only = cmd & !IPC_64;

    match cmd_only {
        IPC_STAT | SEM_STAT | SEM_STAT_ANY => semctl_stat(ns, semid, cmd_only, arg, cred),
        IPC_INFO | SEM_INFO => semctl_info(ns, cmd_only, arg),
        IPC_SET => semctl_set(ns, semid, arg, cred),
        IPC_RMID => semctl_rmid(ns, semid, cred),
        GETVAL | GETPID | GETNCNT | GETZCNT => semctl_get_single(ns, semid, semnum, cmd_only, cred),
        SETVAL => semctl_setval(ns, semid, semnum, arg as i32, cred),
        GETALL => semctl_getall(ns, semid, arg, cred),
        SETALL => semctl_setall(ns, semid, arg, cred),
        _ => Err(KernelError::InvalidArgument),
    }
}

fn semctl_lookup(
    ns: &super::IpcNamespace,
    semid: i32,
    perm: u16,
    cred: &Cred,
) -> KernelResult<Arc<SemArray>> {
    ns.sem_ids()
        .obtain_check(semid, |p| ipc_checkperm(p, perm, cred))
}

fn semctl_index(sem: &SemArray, semnum: i32) -> KernelResult<usize> {
    if semnum < 0 || semnum as u32 >= sem.nsems {
        return Err(KernelError::InvalidArgument);
    }
    Ok(semnum as usize)
}

fn semctl_stat(
    ns: &super::IpcNamespace,
    semid: i32,
    cmd: i32,
    arg: u64,
    cred: &Cred,
) -> KernelResult<i32> {
    // Linux semctl_stat: IPC_STAT by id (returns 0), SEM_STAT / SEM_STAT_ANY
    // by table index (returns the full id); SEM_STAT_ANY skips the read check.
    let kind = match cmd {
        IPC_STAT => StatKind::Id,
        SEM_STAT => StatKind::Index,
        SEM_STAT_ANY => StatKind::IndexAny,
        _ => unreachable!(),
    };
    let (sem, ret) = ns.sem_ids().stat_object(semid, kind, cred)?;
    let mut ds = Semid64Ds::default();
    let mut l = sem.lock_all();
    sem.fill_semid64_ds(&mut l, &mut ds);
    drop(l);
    UserPtr::<Semid64Ds>::new(arg).write(&ds)?;
    Ok(ret)
}

fn semctl_info(ns: &super::IpcNamespace, cmd: i32, arg: u64) -> KernelResult<i32> {
    let ids = ns.sem_ids();
    let (semusz, semaem) = if cmd == SEM_INFO {
        (
            ids.in_use() as i32,
            ns.used_sems.load(Ordering::Relaxed) as i32,
        )
    } else {
        (SEMUSZ, SEMVMX)
    };
    let info = SemInfo {
        semmap: ns.sem_ctls[1],
        semmni: ns.sem_ctls[3],
        semmns: ns.sem_ctls[1],
        semmnu: ns.sem_ctls[1],
        semmsl: ns.sem_ctls[0],
        semopm: ns.sem_ctls[2],
        semume: ns.sem_ctls[2],
        semusz,
        semvmx: SEMVMX,
        semaem,
    };
    let max_id = ids.max_id();
    UserPtr::<SemInfo>::new(arg).write(&info)?;
    Ok(max_id)
}

fn semctl_set(ns: &super::IpcNamespace, semid: i32, arg: u64, cred: &Cred) -> KernelResult<i32> {
    // Copied in first, before the IPC locks (Linux: the copy may fault).
    let ds: Semid64Ds = UserPtr::<Semid64Ds>::new(arg).read()?;
    let _w = ns.sem_ids().rwsem.write();
    let sem = ns.sem_ids().obtain_for_set_or_rmid(semid, cred)?;
    let _l = sem.lock_all();
    sem.perm().update_perm(
        Uid::new(ds.sem_perm.uid),
        Gid::new(ds.sem_perm.gid),
        ds.sem_perm.mode,
    );
    Ok(0)
}

fn semctl_rmid(ns: &super::IpcNamespace, semid: i32, cred: &Cred) -> KernelResult<i32> {
    let _w = ns.sem_ids().rwsem.write();
    let _sem = ns.sem_ids().obtain_for_set_or_rmid(semid, cred)?;
    if let Some(removed) = ns.sem_ids().remove(semid) {
        removed.destroy();
    }
    Ok(0)
}

fn semctl_get_single(
    ns: &super::IpcNamespace,
    semid: i32,
    semnum: i32,
    cmd: i32,
    cred: &Cred,
) -> KernelResult<i32> {
    let sem = semctl_lookup(ns, semid, IPC_PERM_READ, cred)?;
    let idx = semctl_index(&sem, semnum)?;
    let mut l = sem.lock_valid()?;
    if cmd == GETPID {
        return Ok(l.sem(idx).pid.as_deref().map_or(0, Pid::vnr) as i32);
    }
    Ok(match cmd {
        GETVAL => l.sem(idx).val,
        GETNCNT | GETZCNT => count_semcnt(&mut l, idx, cmd == GETZCNT) as i32,
        _ => unreachable!(),
    })
}

fn semctl_setval(
    ns: &super::IpcNamespace,
    semid: i32,
    semnum: i32,
    val: i32,
    cred: &Cred,
) -> KernelResult<i32> {
    // Linux semctl_setval order: value range (ERANGE), id (EINVAL), semnum
    // (EINVAL), then write permission (EACCES).
    if !(0..=SEMVMX).contains(&val) {
        return Err(KernelError::Range);
    }
    let sem = ns
        .sem_ids()
        .find_by_id(semid)
        .ok_or(KernelError::InvalidArgument)?;
    let idx = semctl_index(&sem, semnum)?;
    ipc_checkperm(sem.perm(), IPC_PERM_WRITE, cred)?;
    let pid = current_tgid_pid();
    let mut l = sem.lock_valid()?;
    l.clear_adj(Some(idx));
    let s = l.sem(idx);
    s.val = val;
    s.set_pid(pid.as_ref());
    sem.perm().touch_ctime();
    // Target only semaphore `idx` (and `Pending::Array`) rather than scanning
    // all `0..nsems` under `SemArray.global` (Linux semctl_setval).
    let sop = [Sembuf {
        sem_num: idx as u16,
        sem_op: 1,
        sem_flg: 0,
    }];
    sem.unlock_and_wake(l, Some(&sop));
    Ok(0)
}

fn semctl_getall(ns: &super::IpcNamespace, semid: i32, arg: u64, cred: &Cred) -> KernelResult<i32> {
    let sem = semctl_lookup(ns, semid, IPC_PERM_READ, cred)?;
    let mut vals = crate::util::kmem::try_vec(sem.nsems as usize, 0i32)?;
    {
        let mut l = sem.lock_valid()?;
        for (i, v) in vals.iter_mut().enumerate() {
            *v = l.sem(i).val;
        }
    }
    let mut w = UserSlice::new(arg, vals.len() * 2).writer();
    for &v in &vals {
        w.write(&(v as u16))?;
    }
    Ok(0)
}

fn semctl_setall(ns: &super::IpcNamespace, semid: i32, arg: u64, cred: &Cred) -> KernelResult<i32> {
    let sem = semctl_lookup(ns, semid, IPC_PERM_WRITE, cred)?;
    let mut vals = crate::util::kmem::try_vec(sem.nsems as usize, 0i32)?;
    let mut r = UserSlice::new(arg, vals.len() * 2).reader();
    for v in vals.iter_mut() {
        *v = i32::from(r.read::<u16>()?);
    }
    if vals.iter().any(|&v| v > SEMVMX) {
        return Err(KernelError::Range);
    }
    let pid = current_tgid_pid();
    let mut l = sem.lock_valid()?;
    l.clear_adj(None);
    for (i, &v) in vals.iter().enumerate() {
        let s = l.sem(i);
        s.val = v;
        s.set_pid(pid.as_ref());
    }
    sem.perm().touch_ctime();
    sem.unlock_and_wake(l, None);
    Ok(0)
}

// SEM_UNDO Support - Automatic semaphore adjustment on process exit

/// One process's adjustments of one array (Linux struct sem_undo), on
/// its undo list (`list_proc`, under `SemUndoList.list_proc`'s lock) and
/// on the array's (`list_id`, under `SemArray.global`): both links are
/// set and cleared together, under both locks (find_alloc_undo, freeary,
/// exit_sem), each list holding one reference.
struct SemUndo {
    list_proc: Link,
    list_id: Link,
    /// The undo list it is on (Linux un->ulp); a list freed without
    /// exit_sem (its task never ran) dropped its entries
    ulp: Weak<SemUndoList>,
    /// The array it adjusts: told apart from a later array with the
    /// same id (a list may outlive its namespace's arrays)
    sma: Weak<SemArray>,
    /// The array's id; -1 once freeary took it off both lists. Written
    /// under both locks, read under either (an atomic only for that)
    semid: AtomicI32,
    /// The adjustment of each semaphore (Linux semadj[]): element `n`
    /// under semaphore `n`'s lock, as its value (`SemLock::adj`)
    semadj: Vec<UnsafeCell<i16>>,
}

// SAFETY: `semadj` is only reached through `SemLock::adj`/`clear_adj`,
// which hold the lock covering each element; the other fields are Sync
unsafe impl Sync for SemUndo {}

crate::adapter!(UndoProcA, SemUndo, list_proc);
crate::adapter!(UndoIdA, SemUndo, list_id);

impl SemUndo {
    /// Off its undo list (freeary): the list's lock nests inside the
    /// array's global lock, which the caller holds with the entry just
    /// taken off `list_id`. Returns the upgraded `Arc<SemUndoList>` so the
    /// caller drops it after releasing `SemArray.global`.
    fn unlink_proc(&self) -> Option<Arc<SemUndoList>> {
        let Some(ulp) = self.ulp.upgrade() else {
            // The list is being freed: its drop takes the entry off
            self.semid.store(-1, Ordering::Relaxed);
            return None;
        };
        let mut lp = ulp.list_proc.lock();
        self.semid.store(-1, Ordering::Relaxed);
        // SAFETY: on its undo list while it was on `list_id` (both
        // change together) and the list is alive
        drop(unsafe { lp.remove(self) });
        drop(lp);
        Some(ulp)
    }

    fn semid(&self) -> i32 {
        self.semid.load(Ordering::Relaxed)
    }

    /// For `semid`, `sma`
    fn is(&self, semid: i32, sma: &Arc<SemArray>) -> bool {
        self.semid() == semid && core::ptr::eq(self.sma.as_ptr(), Arc::as_ptr(sma))
    }
}

/// Per-task semaphore undo list (Linux struct sem_undo_list), shared by
/// CLONE_SYSVSEM; the adjustments are applied when the last sharing
/// task exits
pub struct SemUndoList {
    /// Tasks sharing it (Linux refcnt)
    refcnt: AtomicU32,
    /// Its undo structures, most recently used first (Linux ulp->lock
    /// and list_proc); taken under an array's global lock, or alone
    list_proc: Spinlock<ArcList<UndoProcA>>,
}

impl SemUndoList {
    /// Create a new empty undo list
    pub fn new() -> Self {
        Self {
            refcnt: AtomicU32::new(1),
            list_proc: Spinlock::new(ArcList::new()),
        }
    }
}

/// `semid`'s undo structure for `sma` on `list`, moved to the front
/// (Linux lookup_undo)
fn lookup_undo(
    list: &mut ArcList<UndoProcA>,
    semid: i32,
    sma: &Arc<SemArray>,
) -> Option<Arc<SemUndo>> {
    let un = list.remove_first(|u| u.is(semid, sma))?;
    list.push_front(un.clone());
    Some(un)
}

/// The caller's undo structure for `sma` (id `semid`), made if it has
/// none (Linux find_alloc_undo): allocated before the array's lock and
/// looked up again under it; EIDRM if the array was removed meanwhile
fn find_alloc_undo(
    ulp: &Arc<SemUndoList>,
    sma: &Arc<SemArray>,
    semid: i32,
) -> KernelResult<Arc<SemUndo>> {
    if let Some(un) = lookup_undo(&mut ulp.list_proc.lock(), semid, sma) {
        return Ok(un);
    }
    let n = sma.nsems as usize;
    let mut semadj = Vec::new();
    semadj.ktry_reserve_exact(n)?;
    semadj.extend((0..n).map(|_| UnsafeCell::new(0)));
    let new = try_arc(SemUndo {
        list_proc: Link::new(),
        list_id: Link::new(),
        ulp: Arc::downgrade(ulp),
        sma: Arc::downgrade(sma),
        semid: AtomicI32::new(semid),
        semadj,
    })?;
    let mut l = sma.lock_valid()?;
    let mut lp = ulp.list_proc.lock();
    if let Some(un) = lookup_undo(&mut lp, semid, sma) {
        return Ok(un);
    }
    lp.push_front(new.clone());
    l.global()
        .expect("complex mode")
        .list_id
        .push_front(new.clone());
    Ok(new)
}

// Task SemUndo accessors - Task.sysvsem OwnCell under alloc_lock

/// Current task's undo list, created if it has none (Linux get_undo_list):
/// fast path reads lock-free through `&Cur`; slow path allocates before
/// taking `alloc_lock`.
pub fn get_or_create_undo_list(
    me: &crate::task::current::Cur,
) -> Result<Arc<SemUndoList>, KernelError> {
    if let Some(ul) = me.sysvsem() {
        return Ok(ul);
    }
    let new = try_arc(SemUndoList::new())?;
    let old = me.task_lock().set_sysvsem(Some(new.clone()));
    drop(old);
    Ok(new)
}

/// Clone semaphore undo list for a new task
///
/// If `share` is true (CLONE_SYSVSEM set), the child shares the parent's
/// list (Linux copy_semundo: refcount_inc). Otherwise, child starts with
/// None (lazy allocation on first SEM_UNDO operation).
pub fn clone_task_semundo(parent: &crate::task::current::Cur, child: &Task, share: bool) {
    if share {
        // CLONE_SYSVSEM: share the same undo list (parent's list was
        // created before the child in copy_process; child has not started)
        if let Some(undo) = parent.sysvsem() {
            undo.refcnt.fetch_add(1, Ordering::Relaxed);
            let old = child.task_lock().set_sysvsem(Some(undo));
            drop(old);
        }
    }
    // Without CLONE_SYSVSEM: the child starts with no undo list; its
    // first SEM_UNDO operation creates one
}

/// Apply all of task `t`'s semaphore undo operations on its exit
/// (Linux exit_sem), once the last task sharing its list (CLONE_SYSVSEM)
/// lets go: one undo structure at a time, each looked up again under
/// its array's lock and taken off both lists there
pub fn exit_sem(t: &Task) {
    let ulp = t.task_lock().set_sysvsem(None);
    let Some(ulp) = ulp else {
        return;
    };
    if ulp.refcnt.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    let pid = current_tgid_pid();
    loop {
        let (first, semid, sma) = match ulp.list_proc.lock().front() {
            Some(un) => (core::ptr::from_ref(un), un.semid(), un.sma.upgrade()),
            None => break,
        };
        let Some(sma) = sma else {
            // The array is gone without IPC_RMID (its namespace died),
            // and its list with it: nothing to undo. Off the undo list
            // unless freeary took it meanwhile.
            let mut lp = ulp.list_proc.lock();
            let un = lp
                .front()
                .is_some_and(|u| core::ptr::eq(u, first))
                .then(|| lp.pop_front());
            drop(lp);
            drop(un);
            continue;
        };
        // Acquire `sma.lock_all()` directly (never busy-spinning on
        // `is_deleted()`): if `IPC_RMID` is racing, we unlink `un` cleanly
        // under `sma.global -> ulp.list_proc` and skip applying adjustments.
        let mut l = sma.lock_all();
        let mut lp = ulp.list_proc.lock();
        let Some(un) = lp.remove_first(|u| u.is(semid, &sma)) else {
            drop(lp);
            drop(l);
            crate::task::sched::cond_resched();
            continue;
        };
        drop(lp);
        let g = l.global().expect("complex mode");
        // SAFETY: on `list_id` while it was on the undo list (both
        // change together, under both locks)
        let id_ref = unsafe { g.list_id.remove(&un) };
        if !sma.perm().is_deleted() {
            for i in 0..sma.nsems as usize {
                let a = *l.adj(&un, i);
                if a != 0 {
                    let s = l.sem(i);
                    s.val = (s.val + i32::from(a)).clamp(0, SEMVMX);
                    s.set_pid(pid.as_ref());
                }
            }
            sma.unlock_and_wake(l, None);
        } else {
            drop(l);
        }
        drop(id_ref);
        drop(un);
        crate::task::sched::cond_resched();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::IPC_PRIVATE;
    use crate::task::{CAP_SYS_ADMIN, KernelCap};
    use crate::uaccess::UserMem;
    use crate::util::pod::IntoBytes;

    fn make_sem(ns: &Arc<IpcNamespace>, nsems: u32, mode: u16, cred: &Cred) -> Arc<SemArray> {
        let mut sems = Vec::new();
        sems.ktry_reserve_exact(nsems as usize).expect("reserve");
        for _ in 0..nsems {
            sems.push(SemSlot {
                lock: Spinlock::new(()),
                data: UnsafeCell::new(PerSem::new()),
            });
        }
        Arc::new(SemArray {
            perm: KernIpcPerm::new(IPC_PRIVATE, mode, cred),
            nsems,
            sems,
            global: Spinlock::new(GlobalState {
                pending_alter: List::new(),
                pending_const: List::new(),
                complex_count: 0,
                list_id: ArcList::new(),
            }),
            use_global_lock: AtomicU32::new(0),
            ns: Arc::downgrade(ns),
        })
    }

    #[test]
    fn semctl_stat_null_efault_and_info() {
        let ns = Arc::new(IpcNamespace::new_init());
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let other = Cred::new(Uid::new(2000), Gid::new(2000));

        // Wrap to slot 0 with non-zero sequence so full_id != 0.
        ns.sem_ids().inner.write().set_cursor(32768);
        let arr = make_sem(&ns, 3, 0o600, &owner);
        let full_id = ns
            .sem_ids()
            .alloc_id(arr, ns.sem_ctls[3] as u32)
            .expect("alloc sem");
        ns.used_sems.fetch_add(3, Ordering::Relaxed);
        assert_eq!(full_id & 0x7fff, 0);
        assert_ne!(full_id, 0);

        let ds_mem = UserMem::zeroed(core::mem::size_of::<Semid64Ds>());
        // SEM_STAT by index returns full_id; IPC_STAT by full_id returns 0.
        assert_eq!(
            semctl_in(&ns, 0, 0, SEM_STAT, ds_mem.addr(), &owner),
            Ok(full_id)
        );
        assert_eq!(
            semctl_in(&ns, full_id, 0, IPC_STAT, ds_mem.addr(), &owner),
            Ok(0)
        );
        assert_eq!(
            semctl_in(&ns, 0, 0, SEM_STAT, ds_mem.addr(), &other),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            semctl_in(&ns, 0, 0, SEM_STAT_ANY, ds_mem.addr(), &other),
            Ok(full_id)
        );

        // Null buffer returns EFAULT for stat/set/info commands.
        assert_eq!(
            semctl_in(&ns, full_id, 0, IPC_STAT, 0, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            semctl_in(&ns, 0, 0, SEM_STAT, 0, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            semctl_in(&ns, 0, 0, SEM_STAT_ANY, 0, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            semctl_in(&ns, full_id, 0, IPC_SET, 0, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            semctl_in(&ns, 0, 0, IPC_INFO, 0, &owner),
            Err(KernelError::BadAddress)
        );
        assert_eq!(
            semctl_in(&ns, 0, 0, SEM_INFO, 0, &owner),
            Err(KernelError::BadAddress)
        );

        // IPC_INFO / SEM_INFO report limits, usage, and max_id.
        let info_mem = UserMem::zeroed(core::mem::size_of::<SemInfo>());
        assert_eq!(
            semctl_in(&ns, 0, 0, SEM_INFO, info_mem.addr(), &owner),
            Ok(0)
        );
        let info = info_mem.get::<SemInfo>(0);
        assert_eq!(info.semusz, 1);
        assert_eq!(info.semaem, 3);
        assert_eq!(info.semvmx, SEMVMX);

        // IPC_SET updates perm; non-owner rejected; CAP_SYS_ADMIN can IPC_RMID.
        let mut ds = ds_mem.get::<Semid64Ds>(0);
        ds.sem_perm.mode = 0o644;
        ds_mem.write(0, ds.as_bytes());
        assert_eq!(
            semctl_in(&ns, full_id, 0, IPC_SET, ds_mem.addr(), &other),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            semctl_in(&ns, full_id, 0, IPC_SET, ds_mem.addr(), &owner),
            Ok(0)
        );

        let mut admin = Cred::new(Uid::new(2000), Gid::new(2000));
        admin.cap_effective = KernelCap(CAP_SYS_ADMIN.bit());
        admin.cap_permitted = admin.cap_effective;
        assert_eq!(semctl_in(&ns, full_id, 0, IPC_RMID, 0, &admin), Ok(0));
        assert_eq!(ns.used_sems.load(Ordering::Relaxed), 0);
    }

    /// Regression test: storing a counted `Arc<Pid>` in `PerSem` preserves
    /// PID-namespace translation even after the writer exits and its numbers
    /// are released from the IDR (`release_numbers()`), whereas looking up a
    /// bare global PID via `pid::nr_ns` would return 0.
    #[test]
    fn sempid_survives_writer_exit_in_child_pidns() {
        let child_ns =
            crate::ns::PidNamespace::clone_ns(crate::ns::init_pid_ns(), crate::ns::init_user_ns())
                .expect("clone child pidns");
        let writer = crate::task::pid::alloc_pid(&child_ns).expect("alloc writer pid");
        let root_nr = writer.nr();
        let child_nr = writer.nr_ns(&child_ns);
        assert_eq!(child_nr, 1);

        let mut slot = PerSem::new();
        slot.set_pid(Some(&writer));

        // Simulate writer exit: numbers leave the IDR so `pid::nr_ns` fails.
        let _ = writer.release_numbers();
        drop(writer);
        assert_eq!(
            crate::task::pid::nr_ns(u64::from(root_nr), &child_ns),
            0,
            "IDR lookup must fail after exit"
        );
        // The counted `Arc<Pid>` kept by `PerSem` still translates accurately
        // in both the child and root PID namespaces.
        let kept = slot.pid.as_deref().expect("PerSem retains Arc<Pid>");
        assert_eq!(kept.nr_ns(&child_ns), child_nr);
        assert_eq!(kept.nr_ns(crate::ns::init_pid_ns()), root_nr);
    }
}
