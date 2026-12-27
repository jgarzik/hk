//! Out-Of-Memory (OOM) killer (Linux `mm/oom_kill.c`)
//!
//! Selects and terminates a victim process when memory (system-wide or within
//! a cgroup v2 `memory.max` subtree) is exhausted and reclaim cannot free
//! enough pages.
//!
//! ## Badness scoring (Linux `oom_badness`)
//! - The global init and kernel threads (`oom_unkillable_task`),
//!   processes with `oom_score_adj == -1000` (`OOM_SCORE_ADJ_MIN`),
//!   those whose `Mm` has `MMF_OOM_SKIP` set or is gone, and the child
//!   of a vfork still on its parent's address space (`in_vfork`) are
//!   never selected (`None`). A PID namespace's init and a process on
//!   its way out that still has its address space are scored like any
//!   other.
//! - Otherwise: `points = mm.oom_points() + (oom_score_adj * totalpages) / 1000`
//!   (signed `i64`, so negative `oom_score_adj` values remain ranked against
//!   each other as in Linux `mm/oom_kill.c`).
//! - `/proc/<pid>/oom_score` exposes Linux's scaled `0..=2000` score
//!   `(1000 + points * 1000 / totalpages) * 2 / 3` (`0` for `-1000`).
//!
//! ## Locking (`doc/LOCKING.md`)
//! - The OOM reaper (`oom_reaper`, a kernel thread) takes a victim's
//!   private memory after `OOM_REAPER_DELAY` if the victim has not
//!   exited by then, under the victim's `mmap_lock` for reading, taken
//!   by trylock only, and then sets `MMF_OOM_SKIP`: an allocation never
//!   waits for ever behind a victim that cannot run. `REAP_LIST` is a
//!   spin leaf.
//! - `OOM_LOCK` (`sync::Mutex<()>`) serializes OOM selection and kill across
//!   system and memcg OOMs. The page allocator takes it with a trylock
//!   (`oom_trylock`, Linux `__alloc_pages_may_oom`), whatever sleeping
//!   locks its caller holds, and keeps it over the kill and the
//!   attempts on either side of it; a memcg OOM sleeps killably for it
//!   (`oom_lock_killable`). Nobody sleeps or yields holding it.
//! - Victim scoring reads only lock-free atomic counters on `Mm` and
//!   `SignalStruct.oom_score_adj`, NEVER taking any task's `mmap_lock` (so
//!   calling `out_of_memory` from a memcg charge under the caller's
//!   `mmap_lock` cannot invert lock order).
//! - The candidates are walked in place under RCU (Linux
//!   `select_bad_process`): nothing is allocated to choose a victim, and
//!   no reference is dropped inside the walk.
//! - Lock order: the allocating caller's sleeping locks (`mmap_lock`,
//!   an `i_rwsem`, ...) -> `OOM_LOCK` ->
//!   RCU read section { `Task.cgroup` | `SignalStruct.oom_mm` |
//!   `alloc_lock` | `TASKLIST.read()` | `TASKLIST.read()` ->
//!   `alloc_lock` }, each dropped before the next ->
//!   `send_group_sig_info` -> `REAP_LIST`.

use crate::util::string::until_nul;
use alloc::sync::Arc;

use crate::cgroup::Cgroup;
use crate::mm::Mm;
use crate::sync::Mutex;
use crate::task::Task;
use crate::task::tasklist::TaskRef;

/// Minimum `oom_score_adj`: completely exempt from OOM killing
pub const OOM_SCORE_ADJ_MIN: i16 = -1000;
/// Maximum `oom_score_adj`
pub const OOM_SCORE_ADJ_MAX: i16 = 1000;

/// Global OOM serialization mutex (Linux `oom_lock`)
static OOM_LOCK: Mutex<()> = Mutex::new(());

/// The OOM lock, held: what [`out_of_memory`] runs under. Dropped
/// before its holder sleeps or yields for the victim's sake.
pub struct OomLock {
    _held: crate::sync::MutexGuard<'static, ()>,
}

/// Take the OOM lock, sleeping killably for it (a memcg OOM; Linux
/// mem_cgroup_out_of_memory's mutex_lock_killable)
pub fn oom_lock_killable() -> Result<OomLock, crate::util::error::KernelError> {
    OOM_LOCK.lock_killable().map(|g| OomLock { _held: g })
}

/// Take the OOM lock if it is free (the page allocator; Linux
/// __alloc_pages_may_oom's mutex_trylock): whoever holds it is making
/// progress for the caller, which may hold any sleeping lock
pub fn oom_trylock() -> Option<OomLock> {
    OOM_LOCK.try_lock().map(|g| OomLock { _held: g })
}

/// Scope of an OOM invocation
pub enum OomScope {
    /// System-wide OOM (all user processes)
    System,
    /// Memory cgroup v2 OOM (only processes within `cgroup` and descendants)
    Memcg {
        cgroup: Arc<Cgroup>,
        /// Hard limit of the offending cgroup in pages (for `oom_score_adj` scaling)
        limit_pages: u64,
    },
}

/// Pure Linux `oom_badness` formula for unit testing and live scoring.
/// Returns `None` when `adj <= OOM_SCORE_ADJ_MIN`. Signed `i64` preserves
/// relative ordering between negative `oom_score_adj` tasks.
#[inline]
pub fn compute_badness(points: u64, adj: i16, totalpages: u64) -> Option<i64> {
    if adj <= OOM_SCORE_ADJ_MIN {
        return None;
    }
    let total = i128::from(totalpages.max(1));
    let adj_points = (i128::from(adj) * total) / 1000;
    let score = i128::from(points) + adj_points;
    Some(score.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
}

/// Convert raw `oom_badness` points into `/proc/<pid>/oom_score`
/// (Linux `fs/proc/base.c::proc_oom_score`, `0..=2000`, `0` for `-1000`).
#[inline]
pub fn badness_to_proc_score(points: Option<i64>, totalpages: u64) -> u64 {
    let Some(pts) = points else {
        return 0;
    };
    let total = i128::from(totalpages.max(1));
    let adj_max = i128::from(OOM_SCORE_ADJ_MAX);
    let scaled = (adj_max + (i128::from(pts) * adj_max) / total) * 2 / 3;
    scaled.clamp(0, 2000) as u64
}

/// Total system memory + swap in pages (Linux `totalram_pages() + total_swap_pages`)
#[cfg(not(test))]
fn system_totalpages() -> u64 {
    let ram = crate::FRAME_ALLOCATOR.stats().total_bytes / crate::mm::PAGE_SIZE;
    let swap = crate::mm::reclaim::swap::swapfile::swap_totals().0;
    ram.saturating_add(swap).max(1)
}

#[cfg(test)]
fn system_totalpages() -> u64 {
    1 << 18
}

/// `f` on the address space of `t`'s thread group, under the
/// `alloc_lock` of the thread that names it (Linux `find_lock_task_mm`):
/// `t` first, then its siblings, so a process whose leader exited by
/// `pthread_exit()` stays visible. None if no thread has a live one. A
/// thread that is exiting still names its address space until it lets
/// go of it (Linux exit_mm clears `task->mm`).
///
/// Nothing is allocated, and no `MmRef` is taken: dropping one here
/// (under `OOM_LOCK`, and under the caller's `mmap_lock` in a memcg
/// OOM) would run `exit_mmap` if the task exited meanwhile, an AB-BA
/// deadlock. `mm.users() != 0` is read instead. `f` is given the
/// thread too, and runs under spin locks.
#[cfg(not(test))]
fn with_task_mm<R>(t: &Task, f: impl Fn(&Task, &Arc<Mm>) -> R) -> Option<R> {
    let own = |x: &Task| {
        let g = x.task_lock();
        let mm = g.mm()?.arc();
        (mm.users() != 0).then(|| f(x, mm))
    };
    if let Some(r) = own(t) {
        return Some(r);
    }
    let table = crate::task::tasklist::TASKLIST.read();
    table
        .threads(t.pid)
        .filter(|v| v.task.tid() != t.tid())
        .find_map(|v| own(v.task))
}

/// `t` is a thread of the first process, the init of the initial PID
/// namespace (Linux `is_global_init`)
#[cfg(not(test))]
fn is_global_init(t: &Task) -> bool {
    t.pid == 1
}

/// The OOM killer never kills `t` (Linux `oom_unkillable_task`): the
/// global init or a kernel thread. The init of another PID namespace is
/// a process like any other here: SIGKILL from the kernel reaches it
/// (`signal::send`, Linux `sig_task_ignored`: forced).
#[cfg(not(test))]
fn oom_unkillable_task(t: &Task) -> bool {
    is_global_init(t) || t.has_flag(crate::task::pf::KTHREAD)
}

/// The process of `t` is the child of a vfork that still runs on its
/// parent's address space `mm` (Linux `in_vfork`: "CLONE_VFORK does not
/// imply CLONE_VM", so the parent's is compared). `mm` is an identity,
/// never dereferenced; the answer is racy, as on Linux.
#[cfg(not(test))]
fn in_vfork(t: &Task, mm: *const Mm) -> bool {
    let rcu = crate::sync::rcu::read_lock();
    t.parent(&rcu).is_some_and(|p| {
        let g = p.task_lock();
        g.mm().is_some_and(|m| Arc::as_ptr(m.arc()) == mm)
    })
}

/// Task `t`'s process's points (Linux `oom_badness`), found through any
/// of its threads; None if it is not to be killed (the global init, a
/// kernel thread, `oom_score_adj` -1000, an address space already
/// reaped, the child of a vfork) or has no live address space
#[cfg(not(test))]
pub fn oom_badness(t: &Task, totalpages: u64) -> Option<i64> {
    if oom_unkillable_task(t) {
        return None;
    }
    let adj = t.signal()?.oom_score_adj();
    if adj <= OOM_SCORE_ADJ_MIN {
        return None;
    }
    // Under the alloc_lock of the thread that names the address space;
    // its parent's is taken after that one is dropped
    let (points, vfork, mm) = with_task_mm(t, |x, mm| {
        let vfork = !x
            .vfork_done
            .load(core::sync::atomic::Ordering::Acquire)
            .is_null();
        (!mm.oom_skip()).then(|| (mm.oom_points(), vfork, Arc::as_ptr(mm)))
    })??;
    if vfork && in_vfork(t, mm) {
        return None;
    }
    compute_badness(points, adj, totalpages)
}

/// Compute `/proc/<pid>/oom_score` (`0..=1000`) for task `t`
#[cfg(not(test))]
pub fn proc_oom_score(t: &Task) -> u64 {
    let total = system_totalpages();
    badness_to_proc_score(oom_badness(t, total), total)
}

#[cfg(test)]
pub fn proc_oom_score(_t: &Task) -> u64 {
    0
}

/// Outcome of scanning candidate tasks
enum SelectResult<H> {
    /// A victim is not torn down yet: wait for it
    InProgress,
    /// Best victim found (any thread of it)
    Victim(H),
    /// No killable candidate exists
    None,
}

/// What one process means to the choice (Linux `oom_evaluate_task`)
enum Eval {
    /// Not a candidate
    Skip,
    /// It is already dying and will free memory: choose nobody
    Abort,
    /// A candidate with these points
    Points(i64),
}

/// Outcome of scanning for live processes sharing the victim's `mm`.
enum SharerScan<H> {
    Found(H),
    Done { can_reap: bool },
}

/// Environment seam for OOM selection, killing, sharer teardown, and reaping
/// (matching `vmscan::ReclaimOps`). Monomorphized over zero-sized
/// [`KernelOomOps`] in production and over an in-memory mock in host tests.
trait OomOps {
    type Task: ?Sized;
    type TaskHandle;
    type Mm: Clone;
    type Scope;

    fn totalpages(&self, scope: &Self::Scope) -> u64;
    fn is_system_scope(&self, scope: &Self::Scope) -> bool;
    /// If the current task is already dying and will free its memory, queue it
    /// for the OOM reaper, mark it as an OOM victim, and return `true`.
    fn current_will_free_mem_and_mark(&mut self) -> bool;
    fn current_is_noio(&self) -> bool;
    fn with_memalloc<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R;
    fn find_victim(
        &self,
        scope: &Self::Scope,
        eval: impl Fn(&Self::Task) -> Eval,
    ) -> SelectResult<Self::TaskHandle>;
    fn oom_victim_reaped(&self, t: &Self::Task) -> Option<bool>;
    fn oom_badness(&self, t: &Self::Task, totalpages: u64) -> Option<i64>;
    fn task_will_free_mem(&self, t: &Self::TaskHandle) -> Option<Self::Mm>;
    fn task_mm(&self, t: &Self::TaskHandle) -> Option<Self::Mm>;
    fn mark_oom_victim(&mut self, t: &Self::TaskHandle, mm: Self::Mm);
    fn queue_oom_reaper(&mut self, t: &Self::TaskHandle, mm: &Self::Mm);
    fn set_mm_oom_skip(&mut self, mm: &Self::Mm);
    fn log_already_exiting(&mut self, victim: &Self::TaskHandle, scope: &Self::Scope);
    fn log_and_kill_victim(
        &mut self,
        victim: &Self::TaskHandle,
        mm: &Self::Mm,
        scope: &Self::Scope,
    );
    fn next_sharer(&self, victim: &Self::TaskHandle, mm: &Self::Mm)
    -> SharerScan<Self::TaskHandle>;
    fn kill_sharer(&mut self, sharer: &Self::TaskHandle) -> bool;
    fn on_system_deadlock(&mut self);
    fn reap_try_mm(&mut self, mm: &Self::Mm) -> bool;
    fn sleep_reap_retry(&mut self);
    fn log_reap_failed(&mut self, mm: &Self::Mm);
}

#[cfg(not(test))]
impl OomScope {
    /// The pages `oom_score_adj` scales against (Linux `oc->totalpages`)
    fn totalpages(&self) -> u64 {
        match self {
            Self::System => system_totalpages(),
            Self::Memcg { limit_pages, .. } => (*limit_pages).max(1),
        }
    }

    /// Task `t` stands for a process of the scope. System-wide every
    /// thread group leader does (Linux `for_each_process`). In a memory
    /// cgroup every thread whose cgroup is in the subtree does (Linux
    /// `mem_cgroup_scan_tasks`), so a process whose leader has exited,
    /// and left its cgroup, is still found through its other threads;
    /// one seen through several threads scores the same each time.
    fn candidate(&self, t: &Task) -> bool {
        match self {
            Self::System => t.tid() == t.pid,
            Self::Memcg { cgroup, .. } => crate::cgroup::task_under(t, cgroup),
        }
    }
}

/// Linux `oom_evaluate_task` for the process of thread `t`
fn oom_evaluate<O: OomOps>(ops: &O, t: &O::Task, totalpages: u64) -> Eval {
    // Already an OOM victim: until `exit_mmap()` has freed its pages
    // (`MMF_OOM_SKIP`), wait for it instead of killing a bystander
    // (Linux `tsk_is_oom_victim`). This holds even after SIGKILL is
    // dequeued and `exit_mm()` drops `mm_users` to 0.
    if let Some(reaped) = ops.oom_victim_reaped(t) {
        return if reaped { Eval::Skip } else { Eval::Abort };
    }
    // A task that is dying of something else is a candidate like any
    // other: chosen, it is marked instead of killed (`oom_kill_process`)
    ops.oom_badness(t, totalpages)
        .map_or(Eval::Skip, Eval::Points)
}

/// The current task's process is an OOM victim (Linux
/// `tsk_is_oom_victim(current)`, `signal->oom_mm` set): every thread of
/// it, also once SIGKILL is dequeued and it is on its way out. The page
/// allocator gives it part of the reserves and does not let it wait
/// for a kill (`Pgdat::slowpath`).
#[cfg(not(test))]
pub fn current_is_victim() -> bool {
    crate::task::current::current()
        .signal()
        .is_some_and(|s| s.oom_victim_reaped().is_some())
}

#[cfg(test)]
pub fn current_is_victim() -> bool {
    false
}

/// Thread `t`'s process is on its way out (Linux `__task_will_free_mem`):
/// a group exit is under way (SIGNAL_GROUP_EXIT; a fatal signal starts
/// one when it is sent), or `t` is exiting and is the only thread its
/// group still has on its thread list (Linux thread_group_empty: a
/// sibling that has exited but is not reaped yet still counts, so
/// `signal->live` is not the test). hk writes no core dumps, so there
/// is no dump under way to exclude (Linux sig->core_state).
#[cfg(not(test))]
fn task_exiting(t: &Task) -> bool {
    let Some(sig) = t.signal() else {
        return false;
    };
    if matches!(sig.group_exit(), crate::signal::GroupExit::Exit(_)) {
        return true;
    }
    t.has_flag(crate::task::pf::EXITING)
        && crate::task::tasklist::TASKLIST
            .read()
            .threads(t.pid)
            .nth(1)
            .is_none()
}

/// Process `p` runs in `mm` (Linux `process_shares_mm`): the address
/// space of its first thread that still has one, so a process whose
/// leader has exited is known by its other threads
#[cfg(not(test))]
fn process_shares_mm(p: &Task, mm: &Arc<Mm>) -> bool {
    with_task_mm(p, |_, m| Arc::ptr_eq(m, mm)).unwrap_or(false)
}

/// Thread `t` is about to free its address space without help (Linux
/// `task_will_free_mem`): it is exiting, the address space is not
/// reaped yet, and every other process that shares it (vfork, CLONE_VM)
/// is exiting too. The address space, to mark it (`mark_oom_victim`).
#[cfg(not(test))]
fn task_will_free_mem(t: &Task) -> Option<Arc<Mm>> {
    // `t`'s own, not a sibling's (Linux reads task->mm): a count
    // reference, taken under its alloc_lock
    let mm = {
        let g = t.task_lock();
        let m = g.mm()?.arc();
        (m.users() != 0).then(|| m.clone())?
    };
    if !task_exiting(t) || mm.oom_skip() {
        return None;
    }
    if mm.users() <= 1 {
        return Some(mm);
    }
    // "Make sure that all tasks which share the mm with the given
    // tasks are dying as well": each process once, by its leader,
    // which stays on the task list while any of its threads lives
    let rcu = crate::sync::rcu::read_lock();
    let shared_by_live = crate::task::tasklist::for_each_task_rcu(&rcu)
        .filter(|p| p.tid() == p.pid && p.pid != t.pid)
        .any(|p| process_shares_mm(p, &mm) && !task_exiting(p));
    drop(rcu);
    (!shared_by_live).then_some(mm)
}

/// Thread `t`'s process is the OOM victim, `mm` the memory it is to
/// free (Linux `mark_oom_victim`): until `mm` is torn down
/// (`MMF_OOM_SKIP`) no other victim is chosen, and its threads allocate
/// from the reserves.
#[cfg(not(test))]
fn mark_oom_victim(t: &Task, mm: Arc<Mm>) {
    if let Some(sig) = t.signal() {
        sig.set_oom_mm(mm);
    }
}

// The OOM reaper (Linux mm/oom_kill.c oom_reaper)

/// How long a victim has to exit by itself before the reaper takes its
/// memory (Linux OOM_REAPER_DELAY, 2 s)
#[cfg(not(test))]
const OOM_REAPER_DELAY: u64 = 2000 / crate::task::sched::TICK_MS;

/// How often the reaper tries for a victim's mmap_lock, a tenth of a
/// second apart (Linux MAX_OOM_REAP_RETRIES, HZ/10)
const MAX_OOM_REAP_RETRIES: u32 = 10;
#[cfg(not(test))]
const OOM_REAP_RETRY_TICKS: u64 = 100 / crate::task::sched::TICK_MS;

/// The victims' address spaces the reaper has to look at, oldest first,
/// a count reference each (Linux oom_reaper_list under
/// oom_reaper_lock). A spin leaf, thread context; nothing is allocated
/// to queue one (the link is in the `Mm`).
#[cfg(not(test))]
static REAP_LIST: crate::sync::Spinlock<crate::util::list::ArcList<crate::mm::OomReapLink>> =
    crate::sync::Spinlock::new(crate::util::list::ArcList::new());

/// How many are on it: what `oom_reaper` sleeps on (Linux
/// oom_reaper_wait)
#[cfg(not(test))]
static REAP_QUEUED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(not(test))]
static REAP_WAIT: crate::sync::waitqueue::WaitQueue = crate::sync::waitqueue::WaitQueue::new();

/// Hand the victim's address space to the reaper, once, to be reaped
/// if the victim has not exited by itself after [`OOM_REAPER_DELAY`]
/// (Linux `queue_oom_reaper`: a victim asleep on a lock that the
/// allocating task holds never gets to exit)
#[cfg(not(test))]
fn queue_oom_reaper(victim: &Task, mm: &Arc<Mm>) {
    use core::sync::atomic::Ordering;
    let at = crate::task::sched::get_ticks() + OOM_REAPER_DELAY;
    if !mm.queue_oom_reap(at, victim.pid) {
        return;
    }
    REAP_LIST.lock().push_back(mm.clone());
    REAP_QUEUED.fetch_add(1, Ordering::SeqCst);
    REAP_WAIT.wake_one();
}

/// Take the private memory of `mm` away from under its tasks (Linux
/// `oom_reap_task_mm`, `__oom_reap_task_mm`): false if its mmap_lock
/// is held for writing (try again later). Under the lock for reading,
/// which also keeps `exit_mmap` (the lock for writing) out: an address
/// space that has torn itself down (`MMF_OOM_SKIP`) is left alone.
/// Shared mappings stay (the pages are the object's, not the task's),
/// and so do a driver's pages.
#[cfg(not(test))]
fn oom_reap_task_mm(mm: &Arc<Mm>) -> bool {
    use crate::mm::vma::VmFlags;
    let Some(map) = mm.mmap_read_try() else {
        return false;
    };
    if mm.oom_skip() {
        return true;
    }
    // "Tell all users of get_user/copy_from_user etc... that the
    // content is no longer stable": before the first page goes
    mm.set_unstable();
    let t = crate::mm::pgtable::PgTables::new(mm, &map);
    for vma in map.iter() {
        if vma.is_shared() || vma.flags().contains(VmFlags::MIXEDMAP) {
            continue;
        }
        let (start, end) = vma.range();
        // A gather for each VMA: its pages go when it is flushed
        let mut tlb = crate::mm::pgtable::gather::Gather::new(mm);
        crate::mm::vma::memory::zap_range(&mut tlb, t, start, end);
    }
    drop(map);
    crate::printkln!(
        "oom_reaper: reaped process {}, now rss:{}kB",
        mm.oom_reap_pid(),
        mm.rss_pages() * (crate::mm::PAGE_SIZE / 1024)
    );
    true
}

/// Reap one victim (Linux `oom_reap_task`): a few tries for its
/// mmap_lock, and then, reaped or not, it is hidden from the OOM
/// killer (`MMF_OOM_SKIP`), so that the next victim can be chosen
fn oom_reap_task_with<O: OomOps>(ops: &mut O, mm: &O::Mm) {
    let mut attempts = 0;
    while !ops.reap_try_mm(mm) {
        attempts += 1;
        if attempts == MAX_OOM_REAP_RETRIES {
            ops.log_reap_failed(mm);
            break;
        }
        ops.sleep_reap_retry();
    }
    ops.set_mm_oom_skip(mm);
}

#[cfg(not(test))]
fn oom_reap_task(mm: Arc<Mm>) {
    oom_reap_task_with(&mut KernelOomOps, &mm);
}

/// The reaper thread (Linux `oom_reaper`)
#[cfg(not(test))]
fn oom_reaper() {
    use crate::task::sched::{get_ticks, sleep_current_until};
    use core::sync::atomic::Ordering;
    loop {
        REAP_WAIT.wait_event(|| REAP_QUEUED.load(Ordering::SeqCst) != 0);
        let Some(mm) = REAP_LIST.lock().pop_front() else {
            continue;
        };
        REAP_QUEUED.fetch_sub(1, Ordering::SeqCst);
        // "Give the OOM victim time to exit naturally before invoking
        // the oom_reaper"; the list is in the order of these ticks
        loop {
            let (now, at) = (get_ticks(), mm.oom_reap_at());
            if now >= at {
                break;
            }
            sleep_current_until(at);
        }
        oom_reap_task(mm);
    }
}

/// Start the reaper thread, once, at boot (Linux `oom_init`)
pub fn start_oom_reaper() {
    #[cfg(not(test))]
    if let Err(e) = crate::task::kthread::kthread_run("oom_reaper", None, oom_reaper) {
        panic!("mm: failed to start oom_reaper: {e:?}");
    }
}

/// Production OOM backend (zero-sized: fully inlined by monomorphization).
#[cfg(not(test))]
struct KernelOomOps;

#[cfg(not(test))]
impl OomOps for KernelOomOps {
    type Task = Task;
    type TaskHandle = TaskRef;
    type Mm = Arc<Mm>;
    type Scope = OomScope;

    #[inline]
    fn totalpages(&self, scope: &Self::Scope) -> u64 {
        scope.totalpages()
    }

    #[inline]
    fn is_system_scope(&self, scope: &Self::Scope) -> bool {
        matches!(scope, OomScope::System)
    }

    #[inline]
    fn current_will_free_mem_and_mark(&mut self) -> bool {
        let me = crate::task::current::current();
        if let Some(mm) = task_will_free_mem(&me) {
            queue_oom_reaper(&me, &mm);
            mark_oom_victim(&me, mm);
            return true;
        }
        false
    }

    #[inline]
    fn current_is_noio(&self) -> bool {
        crate::task::current::current().has_flag(crate::task::pf::MEMALLOC_NOIO)
    }

    #[inline]
    fn with_memalloc<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || f(self))
    }

    fn find_victim(
        &self,
        scope: &Self::Scope,
        eval: impl Fn(&Self::Task) -> Eval,
    ) -> SelectResult<Self::TaskHandle> {
        let g = crate::sync::rcu::read_lock();
        let mut best: Option<(&Task, i64)> = None;
        for t in crate::task::tasklist::for_each_task_rcu(&g).filter(|t| scope.candidate(t)) {
            match eval(t) {
                Eval::Abort => return SelectResult::InProgress,
                Eval::Points(p) if best.is_none_or(|(_, b)| p > b) => best = Some((t, p)),
                _ => {}
            }
        }
        best.map_or(SelectResult::None, |(t, _)| {
            SelectResult::Victim(crate::task::tasklist::task_ref(t))
        })
    }

    #[inline]
    fn oom_victim_reaped(&self, t: &Self::Task) -> Option<bool> {
        t.signal().and_then(|s| s.oom_victim_reaped())
    }

    #[inline]
    fn oom_badness(&self, t: &Self::Task, totalpages: u64) -> Option<i64> {
        oom_badness(t, totalpages)
    }

    #[inline]
    fn task_will_free_mem(&self, t: &Self::TaskHandle) -> Option<Self::Mm> {
        task_will_free_mem(t)
    }

    #[inline]
    fn task_mm(&self, t: &Self::TaskHandle) -> Option<Self::Mm> {
        with_task_mm(t, |_, m| m.clone())
    }

    #[inline]
    fn mark_oom_victim(&mut self, t: &Self::TaskHandle, mm: Self::Mm) {
        mark_oom_victim(t, mm);
    }

    #[inline]
    fn queue_oom_reaper(&mut self, t: &Self::TaskHandle, mm: &Self::Mm) {
        queue_oom_reaper(t, mm);
    }

    #[inline]
    fn set_mm_oom_skip(&mut self, mm: &Self::Mm) {
        mm.set_oom_skip();
    }

    fn log_already_exiting(&mut self, victim: &Self::TaskHandle, scope: &Self::Scope) {
        let prefix = match scope {
            OomScope::System => "Out of memory",
            OomScope::Memcg { .. } => "Memory cgroup out of memory",
        };
        crate::printkln!(
            "{}: OOM victim {} is already exiting. Skip killing the task",
            prefix,
            victim.pid
        );
    }

    fn log_and_kill_victim(
        &mut self,
        victim: &Self::TaskHandle,
        mm: &Self::Mm,
        scope: &Self::Scope,
    ) {
        let prefix = match scope {
            OomScope::System => "Out of memory",
            OomScope::Memcg { .. } => "Memory cgroup out of memory",
        };
        let adj = victim.signal().map_or(0, |s| s.oom_score_adj());
        let comm_raw = victim.task_lock().comm();
        let comm = crate::fs::name::Escaped(until_nul(&comm_raw));
        let rss_kb = mm.rss_pages() * (crate::mm::PAGE_SIZE / 1024);
        let (sw_tot, sw_free) = crate::mm::reclaim::swap::swapfile::swap_totals();
        let lru = crate::mm::reclaim::lru::LRUVEC.counts();
        crate::printkln!(
            "{}: Killed process {} ({}) anon-rss:{}kB, oom_score_adj:{} [swap:{}/{}kB lru:ia={},aa={},if={},af={}]",
            prefix,
            victim.pid,
            comm,
            rss_kb,
            adj,
            sw_free * 4,
            sw_tot * 4,
            lru[0],
            lru[1],
            lru[2],
            lru[3],
        );
        let _ = crate::signal::send_group_sig_info(
            victim,
            crate::signal::SIGKILL,
            crate::signal::SendInfo::Kernel,
        );
    }

    fn next_sharer(
        &self,
        victim: &Self::TaskHandle,
        mm: &Self::Mm,
    ) -> SharerScan<Self::TaskHandle> {
        let rcu = crate::sync::rcu::read_lock();
        let mut can_reap = true;
        for p in crate::task::tasklist::for_each_task_rcu(&rcu) {
            if p.tid() != p.pid || p.pid == victim.pid || p.has_flag(crate::task::pf::KTHREAD) {
                continue;
            }
            if !process_shares_mm(p, mm) || task_exiting(p) {
                continue;
            }
            if is_global_init(p) {
                can_reap = false;
                continue;
            }
            return SharerScan::Found(crate::task::tasklist::task_ref(p));
        }
        SharerScan::Done { can_reap }
    }

    fn kill_sharer(&mut self, sharer: &Self::TaskHandle) -> bool {
        crate::printkln!(
            "Out of memory: Killed process {} sharing the victim's memory",
            sharer.pid
        );
        let sent = crate::signal::send_group_sig_info(
            sharer,
            crate::signal::SIGKILL,
            crate::signal::SendInfo::Kernel,
        );
        sent.is_ok() && task_exiting(sharer)
    }

    fn on_system_deadlock(&mut self) {
        panic!("Out of memory and no killable processes: system is deadlocked on memory");
    }

    fn reap_try_mm(&mut self, mm: &Self::Mm) -> bool {
        oom_reap_task_mm(mm)
    }

    fn sleep_reap_retry(&mut self) {
        use crate::task::sched::{get_ticks, sleep_current_until};
        sleep_current_until(get_ticks() + OOM_REAP_RETRY_TICKS);
    }

    fn log_reap_failed(&mut self, mm: &Self::Mm) {
        crate::printkln!("oom_reaper: unable to reap pid:{}", mm.oom_reap_pid());
    }
}

/// The process to kill in `scope` (Linux `select_bad_process`): walks
/// candidates via `ops.find_victim` (in kernel: in-place under RCU with zero
/// allocation).
fn select_bad_process<O: OomOps>(ops: &O, scope: &O::Scope) -> SelectResult<O::TaskHandle> {
    let totalpages = ops.totalpages(scope);
    ops.find_victim(scope, |t| oom_evaluate(ops, t, totalpages))
}

/// Kill the selected victim and log in Linux `oom_kill_process` format;
/// false if it has no address space any more (Linux
/// `__oom_kill_process`: "is already exiting", nothing sent).
///
/// A victim that is already exiting is not killed again, only marked
/// (Linux: "If the task is already exiting, don't alarm the sysadmin
/// or kill its children or threads, just give it access to memory
/// reserves"); false then too.
///
/// Marks `signal->oom_mm` (`mark_oom_victim`) without setting `MMF_OOM_SKIP`
/// here — `exit_mmap()` sets `MMF_OOM_SKIP` only after freeing and uncharging
/// user pages, so concurrent OOMs observe `InProgress` until the victim
/// actually drains its memory.
/// Reserve access for the victim's threads is granted in the page
/// allocator through `current_is_victim` (never writing another task's
/// `Task.flags`).
fn oom_kill_process<O: OomOps>(ops: &mut O, victim: &O::TaskHandle, scope: &O::Scope) -> bool {
    if let Some(mm) = ops.task_will_free_mem(victim) {
        ops.queue_oom_reaper(victim, &mm);
        ops.mark_oom_victim(victim, mm);
        return false;
    }
    // A count reference (Linux mmgrab under find_lock_task_mm)
    let Some(mm) = ops.task_mm(victim) else {
        ops.log_already_exiting(victim, scope);
        return false;
    };
    ops.mark_oom_victim(victim, mm.clone());
    ops.log_and_kill_victim(victim, &mm, scope);
    if kill_sharers(ops, victim, &mm) {
        ops.queue_oom_reaper(victim, &mm);
    } else {
        // "can_oom_reap = false": hidden from the OOM killer at once
        ops.set_mm_oom_skip(&mm);
    }
    true
}

/// Kill every other process that shares `mm` with `victim` (vfork,
/// CLONE_VM; Linux `__oom_kill_process`: "Kill all user processes
/// sharing victim->mm in other thread groups, if any"), so that the
/// memory really goes and the reaper may take it. False if one of them
/// is the global init, which is not killed: the address space is then
/// not reaped. A PID namespace's init is killed like any other process.
fn kill_sharers<O: OomOps>(ops: &mut O, victim: &O::TaskHandle, mm: &O::Mm) -> bool {
    loop {
        match ops.next_sharer(victim, mm) {
            SharerScan::Done { can_reap } => return can_reap,
            SharerScan::Found(p) => {
                // Not exiting after all: it keeps the memory, and the walk
                // would find it again
                if !ops.kill_sharer(&p) {
                    return false;
                }
            }
        }
    }
}

/// Outcome of `out_of_memory()`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OomResult {
    /// A victim process was selected and sent `SIGKILL`
    Killed,
    /// A victim, or the caller itself, is on its way out: wait for it
    InProgress,
    /// No killable victim exists in the scope
    NoVictim,
}

/// Core Linux `out_of_memory` policy, parameterized over [`OomOps`].
fn out_of_memory_with<O: OomOps>(ops: &mut O, scope: &O::Scope) -> OomResult {
    if ops.current_will_free_mem_and_mark() {
        return OomResult::InProgress;
    }
    if ops.is_system_scope(scope) && ops.current_is_noio() {
        return OomResult::InProgress;
    }

    // Under PF_MEMALLOC, so the kill's signal queue entry and log
    // record have the reserves and never re-enter direct reclaim while
    // holding OOM_LOCK (choosing allocates nothing)
    let res = ops.with_memalloc(|ops| match select_bad_process(ops, scope) {
        SelectResult::InProgress => OomResult::InProgress,
        SelectResult::Victim(task) if oom_kill_process(ops, &task, scope) => OomResult::Killed,
        SelectResult::Victim(_) => OomResult::InProgress,
        SelectResult::None => OomResult::NoVictim,
    });
    if res == OomResult::NoVictim && ops.is_system_scope(scope) {
        ops.on_system_deadlock();
    }
    res
}

/// Invoke the OOM killer for `scope` (Linux `out_of_memory`, in its
/// order), under the OOM lock, which the caller holds, and gives up
/// before it lets the victim have the CPU:
/// - a caller that is itself exiting is the victim: marked, so that it
///   gets the reserves and exits, and nobody is killed;
/// - a system-wide OOM for an allocation that may not do I/O
///   (`PF_MEMALLOC_NOIO`) kills nobody ("The OOM killer does not
///   compensate for IO-less reclaim"): it counts as progress;
/// - a victim not yet torn down ends the choice (`oom_evaluate`);
/// - only then, system-wide with nothing to kill, is it the end (Linux:
///   "System is deadlocked on memory").
pub fn out_of_memory(_held: &OomLock, scope: OomScope) -> OomResult {
    #[cfg(not(test))]
    {
        out_of_memory_with(&mut KernelOomOps, &scope)
    }
    #[cfg(test)]
    {
        let _ = scope;
        OomResult::NoVictim
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn badness_and_score_adj_semantics() {
        let total = 10_000;
        // oom_score_adj == -1000 is completely exempt
        assert_eq!(compute_badness(9_000, OOM_SCORE_ADJ_MIN, total), None);
        assert_eq!(badness_to_proc_score(None, total), 0);

        // Positive adj boosts small process above larger process
        let big = compute_badness(4_000, 0, total).unwrap();
        let small_boosted = compute_badness(100, 500, total).unwrap();
        assert!(small_boosted > big, "{small_boosted} vs {big}");

        // Negative adj produces signed points so different negative weights
        // remain ranked against each other (-200 is more killable than -800)
        let adj_neg_200 = compute_badness(100, -200, total).unwrap();
        let adj_neg_800 = compute_badness(100, -800, total).unwrap();
        assert!(adj_neg_200 < 0 && adj_neg_800 < 0);
        assert!(adj_neg_200 > adj_neg_800, "{adj_neg_200} vs {adj_neg_800}");

        // /proc/<pid>/oom_score uses Linux (1000 + pts*1000/total) * 2 / 3
        assert_eq!(
            badness_to_proc_score(compute_badness(5_000, 0, total), total),
            1000
        );
        assert_eq!(
            badness_to_proc_score(compute_badness(0, 0, total), total),
            666
        );
        assert!(badness_to_proc_score(compute_badness(9_000, 500, total), total) <= 2000);
    }

    #[derive(Clone)]
    struct MockTask {
        pid: u32,
        kthread: bool,
        adj: i16,
        mm_id: Option<u32>,
        in_vfork: bool,
        exiting: bool,
        noio: bool,
        oom_victim_mm: Option<u32>,
    }

    impl MockTask {
        fn user(pid: u32, mm_id: u32, adj: i16) -> Self {
            Self {
                pid,
                kthread: false,
                adj,
                mm_id: Some(mm_id),
                in_vfork: false,
                exiting: false,
                noio: false,
                oom_victim_mm: None,
            }
        }
    }

    #[derive(Clone, Copy)]
    struct MockMm {
        id: u32,
        points: u64,
        oom_skip: bool,
    }

    #[derive(Clone, Copy)]
    enum MockScope {
        System,
        Memcg { limit_pages: u64 },
    }

    struct TestOomOps {
        tasks: alloc::vec::Vec<MockTask>,
        mms: alloc::vec::Vec<MockMm>,
        current_idx: usize,
        killed: alloc::vec::Vec<u32>,
        reaped_queued: alloc::vec::Vec<u32>,
        already_exiting_logged: alloc::vec::Vec<u32>,
        deadlocked: bool,
        reap_succeeds_after: u32,
        reap_attempts: u32,
        reap_sleeps: u32,
        reap_failed_logged: bool,
    }

    impl TestOomOps {
        fn new(tasks: alloc::vec::Vec<MockTask>, mms: alloc::vec::Vec<MockMm>) -> Self {
            Self {
                tasks,
                mms,
                current_idx: 0,
                killed: alloc::vec::Vec::new(),
                reaped_queued: alloc::vec::Vec::new(),
                already_exiting_logged: alloc::vec::Vec::new(),
                deadlocked: false,
                reap_succeeds_after: 1,
                reap_attempts: 0,
                reap_sleeps: 0,
                reap_failed_logged: false,
            }
        }

        fn mm(&self, id: u32) -> &MockMm {
            self.mms.iter().find(|m| m.id == id).unwrap()
        }

        fn mm_mut(&mut self, id: u32) -> &mut MockMm {
            self.mms.iter_mut().find(|m| m.id == id).unwrap()
        }
    }

    impl OomOps for TestOomOps {
        type Task = MockTask;
        type TaskHandle = usize;
        type Mm = u32;
        type Scope = MockScope;

        fn totalpages(&self, scope: &Self::Scope) -> u64 {
            match *scope {
                MockScope::System => 10_000,
                MockScope::Memcg { limit_pages } => limit_pages.max(1),
            }
        }

        fn is_system_scope(&self, scope: &Self::Scope) -> bool {
            matches!(scope, MockScope::System)
        }

        fn current_will_free_mem_and_mark(&mut self) -> bool {
            let Some(me) = (self.current_idx < self.tasks.len()).then_some(self.current_idx) else {
                return false;
            };
            if let Some(mm) = self.task_will_free_mem(&me) {
                self.queue_oom_reaper(&me, &mm);
                self.mark_oom_victim(&me, mm);
                return true;
            }
            false
        }

        fn current_is_noio(&self) -> bool {
            self.tasks.get(self.current_idx).is_some_and(|t| t.noio)
        }

        fn with_memalloc<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
            f(self)
        }

        fn find_victim(
            &self,
            _scope: &Self::Scope,
            eval: impl Fn(&Self::Task) -> Eval,
        ) -> SelectResult<Self::TaskHandle> {
            let mut best: Option<(usize, i64)> = None;
            for (i, t) in self.tasks.iter().enumerate() {
                match eval(t) {
                    Eval::Abort => return SelectResult::InProgress,
                    Eval::Points(p) if best.is_none_or(|(_, b)| p > b) => best = Some((i, p)),
                    _ => {}
                }
            }
            best.map_or(SelectResult::None, |(i, _)| SelectResult::Victim(i))
        }

        fn oom_victim_reaped(&self, t: &Self::Task) -> Option<bool> {
            t.oom_victim_mm.map(|id| self.mm(id).oom_skip)
        }

        fn oom_badness(&self, t: &Self::Task, totalpages: u64) -> Option<i64> {
            if t.pid == 1 || t.kthread || t.in_vfork {
                return None;
            }
            let mm = self.mm(t.mm_id?);
            if mm.oom_skip {
                return None;
            }
            compute_badness(mm.points, t.adj, totalpages)
        }

        fn task_will_free_mem(&self, t: &Self::TaskHandle) -> Option<Self::Mm> {
            let task = &self.tasks[*t];
            let mm_id = task.mm_id?;
            if !task.exiting || self.mm(mm_id).oom_skip {
                return None;
            }
            let shared_live = self
                .tasks
                .iter()
                .any(|p| p.pid != task.pid && p.mm_id == Some(mm_id) && !p.exiting);
            (!shared_live).then_some(mm_id)
        }

        fn task_mm(&self, t: &Self::TaskHandle) -> Option<Self::Mm> {
            self.tasks[*t].mm_id
        }

        fn mark_oom_victim(&mut self, t: &Self::TaskHandle, mm: Self::Mm) {
            self.tasks[*t].oom_victim_mm = Some(mm);
        }

        fn queue_oom_reaper(&mut self, _t: &Self::TaskHandle, mm: &Self::Mm) {
            self.reaped_queued.push(*mm);
        }

        fn set_mm_oom_skip(&mut self, mm: &Self::Mm) {
            self.mm_mut(*mm).oom_skip = true;
        }

        fn log_already_exiting(&mut self, victim: &Self::TaskHandle, _scope: &Self::Scope) {
            self.already_exiting_logged.push(self.tasks[*victim].pid);
        }

        fn log_and_kill_victim(
            &mut self,
            victim: &Self::TaskHandle,
            _mm: &Self::Mm,
            _scope: &Self::Scope,
        ) {
            self.tasks[*victim].exiting = true;
            self.killed.push(self.tasks[*victim].pid);
        }

        fn next_sharer(
            &self,
            victim: &Self::TaskHandle,
            mm: &Self::Mm,
        ) -> SharerScan<Self::TaskHandle> {
            let vpid = self.tasks[*victim].pid;
            let mut can_reap = true;
            for (i, p) in self.tasks.iter().enumerate() {
                if p.pid == vpid || p.kthread || p.mm_id != Some(*mm) || p.exiting {
                    continue;
                }
                if p.pid == 1 {
                    can_reap = false;
                    continue;
                }
                return SharerScan::Found(i);
            }
            SharerScan::Done { can_reap }
        }

        fn kill_sharer(&mut self, sharer: &Self::TaskHandle) -> bool {
            self.tasks[*sharer].exiting = true;
            self.killed.push(self.tasks[*sharer].pid);
            true
        }

        fn on_system_deadlock(&mut self) {
            self.deadlocked = true;
        }

        fn reap_try_mm(&mut self, _mm: &Self::Mm) -> bool {
            self.reap_attempts += 1;
            self.reap_attempts >= self.reap_succeeds_after
        }

        fn sleep_reap_retry(&mut self) {
            self.reap_sleeps += 1;
        }

        fn log_reap_failed(&mut self, _mm: &Self::Mm) {
            self.reap_failed_logged = true;
        }
    }

    #[test]
    fn out_of_memory_selection_exiting_noio_and_reaped_victim() {
        // 1. Caller already exiting marks itself + queues reaper -> InProgress, nobody killed.
        let mut me = MockTask::user(10, 1, 0);
        me.exiting = true;
        let other = MockTask::user(20, 2, 0);
        let mut ops = TestOomOps::new(
            alloc::vec![me, other],
            alloc::vec![
                MockMm {
                    id: 1,
                    points: 100,
                    oom_skip: false
                },
                MockMm {
                    id: 2,
                    points: 5000,
                    oom_skip: false
                },
            ],
        );
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::System),
            OomResult::InProgress
        );
        assert!(ops.killed.is_empty());
        assert_eq!(ops.reaped_queued, alloc::vec![1]);
        assert_eq!(ops.tasks[0].oom_victim_mm, Some(1));

        // 2. PF_MEMALLOC_NOIO under System scope returns InProgress without scanning;
        //    under Memcg scope it still scans and kills the highest-badness process.
        let mut caller = MockTask::user(10, 1, -1000);
        caller.noio = true;
        let init = MockTask::user(1, 10, 0);
        let mut kt = MockTask::user(2, 11, 0);
        kt.kthread = true;
        let mut vfork = MockTask::user(11, 2, 0);
        vfork.in_vfork = true;
        let small = MockTask::user(12, 3, 0);
        let big = MockTask::user(13, 4, 0);
        let mut ops = TestOomOps::new(
            alloc::vec![caller, init, kt, vfork, small, big],
            alloc::vec![
                MockMm {
                    id: 1,
                    points: 100,
                    oom_skip: false
                },
                MockMm {
                    id: 10,
                    points: 9000,
                    oom_skip: false
                },
                MockMm {
                    id: 11,
                    points: 9000,
                    oom_skip: false
                },
                MockMm {
                    id: 2,
                    points: 8000,
                    oom_skip: false
                },
                MockMm {
                    id: 3,
                    points: 500,
                    oom_skip: false
                },
                MockMm {
                    id: 4,
                    points: 2000,
                    oom_skip: false
                },
            ],
        );
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::System),
            OomResult::InProgress
        );
        assert!(ops.killed.is_empty());

        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::Memcg { limit_pages: 4000 }),
            OomResult::Killed
        );
        assert_eq!(ops.killed, alloc::vec![13]);
        assert_eq!(ops.reaped_queued, alloc::vec![4]);

        // 3. Un-reaped victim aborts scan -> InProgress; once oom_skip is set, next victim is chosen.
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::Memcg { limit_pages: 4000 }),
            OomResult::InProgress
        );
        ops.mm_mut(4).oom_skip = true;
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::Memcg { limit_pages: 4000 }),
            OomResult::Killed
        );
        assert_eq!(ops.killed, alloc::vec![13, 12]);
    }

    #[test]
    fn out_of_memory_sharers_deadlock_and_reaper_retries() {
        // CLONE_VM sharer is killed alongside victim and mm is queued for reaper.
        let mut ops = TestOomOps::new(
            alloc::vec![
                MockTask::user(10, 1, -1000),
                MockTask::user(20, 2, 0),
                MockTask::user(21, 2, 0),
            ],
            alloc::vec![
                MockMm {
                    id: 1,
                    points: 10,
                    oom_skip: false
                },
                MockMm {
                    id: 2,
                    points: 3000,
                    oom_skip: false
                },
            ],
        );
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::System),
            OomResult::Killed
        );
        assert_eq!(ops.killed, alloc::vec![20, 21]);
        assert_eq!(ops.reaped_queued, alloc::vec![2]);
        assert!(!ops.mm(2).oom_skip);

        // Global init sharing victim's mm prevents reaping and sets MMF_OOM_SKIP immediately.
        let mut ops = TestOomOps::new(
            alloc::vec![MockTask::user(1, 2, 0), MockTask::user(20, 2, 0),],
            alloc::vec![MockMm {
                id: 2,
                points: 3000,
                oom_skip: false
            }],
        );
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::System),
            OomResult::Killed
        );
        assert_eq!(ops.killed, alloc::vec![20]);
        assert!(ops.reaped_queued.is_empty());
        assert!(ops.mm(2).oom_skip);

        // NoVictim: Memcg returns NoVictim; System triggers deadlock hook.
        let mut ops = TestOomOps::new(
            alloc::vec![MockTask::user(1, 1, 0)],
            alloc::vec![MockMm {
                id: 1,
                points: 100,
                oom_skip: false
            }],
        );
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::Memcg { limit_pages: 100 }),
            OomResult::NoVictim
        );
        assert!(!ops.deadlocked);
        assert_eq!(
            out_of_memory_with(&mut ops, &MockScope::System),
            OomResult::NoVictim
        );
        assert!(ops.deadlocked);

        // oom_reap_task_with retries up to MAX_OOM_REAP_RETRIES then sets MMF_OOM_SKIP.
        ops.reap_succeeds_after = MAX_OOM_REAP_RETRIES + 5;
        oom_reap_task_with(&mut ops, &1);
        assert_eq!(ops.reap_attempts, MAX_OOM_REAP_RETRIES);
        assert_eq!(ops.reap_sleeps, MAX_OOM_REAP_RETRIES - 1);
        assert!(ops.reap_failed_logged);
        assert!(ops.mm(1).oom_skip);
    }
}
