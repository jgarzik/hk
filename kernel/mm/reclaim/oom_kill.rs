//! Out-Of-Memory (OOM) killer (Linux `mm/oom_kill.c`)
//!
//! Selects and terminates a victim process when memory (system-wide or within
//! a cgroup v2 `memory.max` subtree) is exhausted and reclaim cannot free
//! enough pages.
//!
//! ## Badness scoring (Linux `oom_badness`)
//! - Global init (PID 1), kernel threads (`PF_KTHREAD`), tasks with
//!   `SIGNAL_UNKILLABLE`, exiting tasks (`PF_EXITING`), tasks whose `Mm`
//!   has `MMF_OOM_SKIP` set, and tasks with `oom_score_adj == -1000`
//!   (`OOM_SCORE_ADJ_MIN`) are never selected (`None`).
//! - Otherwise: `points = mm.oom_points() + (oom_score_adj * totalpages) / 1000`
//!   (signed `i64`, so negative `oom_score_adj` values remain ranked against
//!   each other as in Linux `mm/oom_kill.c`).
//! - `/proc/<pid>/oom_score` exposes Linux's scaled `0..=2000` score
//!   `(1000 + points * 1000 / totalpages) * 2 / 3` (`0` for `-1000`).
//!
//! ## Locking (`doc/LOCKING.md`)
//! - `OOM_LOCK` (`sync::Mutex<()>`) serializes OOM selection and kill across
//!   system and memcg OOMs. The page allocator takes it with a trylock
//!   (`oom_trylock`, Linux `__alloc_pages_may_oom`), whatever sleeping
//!   locks its caller holds; a memcg OOM sleeps for it (`oom_lock`).
//! - Victim scoring reads only lock-free atomic counters on `Mm` and
//!   `SignalStruct.oom_score_adj`, NEVER taking any task's `mmap_lock` (so
//!   calling `out_of_memory` from a memcg charge under the caller's
//!   `mmap_lock` cannot invert lock order).
//! - The candidates are walked in place under RCU (Linux
//!   `select_bad_process`): nothing is allocated to choose a victim, and
//!   no reference is dropped inside the walk.
//! - Lock order: the allocating caller's sleeping locks (`mmap_lock`,
//!   an `i_rwsem`, ...) -> `OOM_LOCK` ->
//!   RCU read section { `Task.cgroup` | `SignalStruct.oom_mm` | the
//!   siglock | `alloc_lock` | `TASKLIST.read()` -> `alloc_lock` }, each
//!   dropped before the next -> `send_group_sig_info`.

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

/// The OOM lock, held: what [`out_of_memory`] runs under
pub struct OomLock {
    _held: crate::sync::MutexGuard<'static, ()>,
}

/// Take the OOM lock, sleeping for it (a memcg OOM; Linux
/// mem_cgroup_out_of_memory)
pub fn oom_lock() -> OomLock {
    OomLock {
        _held: OOM_LOCK.lock(),
    }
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
/// deadlock. `mm.users() != 0` is read instead. `f` runs under spin
/// locks.
#[cfg(not(test))]
fn with_task_mm<R>(t: &Task, f: impl Fn(&Arc<Mm>) -> R) -> Option<R> {
    let own = |x: &Task| {
        let g = x.task_lock();
        let mm = g.mm()?.arc();
        (mm.users() != 0).then(|| f(mm))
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

/// Task `t`'s process's points (Linux `oom_badness`), found through any
/// of its threads; None if it is unkillable or has no live address
/// space
#[cfg(not(test))]
pub fn oom_badness(t: &Task, totalpages: u64) -> Option<i64> {
    if t.pid <= 1 || t.has_flag(crate::task::pf::KTHREAD) {
        return None;
    }
    let sig = t.cpu_group()?;
    if sig.unkillable() {
        return None;
    }
    let adj = sig.oom_score_adj();
    if adj <= OOM_SCORE_ADJ_MIN {
        return None;
    }
    let points = with_task_mm(t, |mm| (!mm.oom_skip()).then(|| mm.oom_points()))??;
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
#[cfg(not(test))]
enum SelectResult {
    /// A victim is not torn down yet: wait for it
    InProgress,
    /// Best victim found (any thread of it)
    Victim(TaskRef),
    /// No killable candidate exists
    None,
}

/// What one process means to the choice (Linux `oom_evaluate_task`)
#[cfg(not(test))]
enum Eval {
    /// Not a candidate
    Skip,
    /// It is already dying and will free memory: choose nobody
    Abort,
    /// A candidate with these points
    Points(i64),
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
#[cfg(not(test))]
fn oom_evaluate(t: &Task, totalpages: u64) -> Eval {
    // Already an OOM victim: until `exit_mmap()` has freed its pages
    // (`MMF_OOM_SKIP`), wait for it instead of killing a bystander
    // (Linux `tsk_is_oom_victim`). This holds even after SIGKILL is
    // dequeued and `exit_mm()` drops `mm_users` to 0.
    if let Some(reaped) = t.cpu_group().and_then(|s| s.oom_victim_reaped()) {
        return if reaped { Eval::Skip } else { Eval::Abort };
    }
    // A task that is dying of something else is a candidate like any
    // other: chosen, it is marked instead of killed (`oom_kill_process`)
    oom_badness(t, totalpages).map_or(Eval::Skip, Eval::Points)
}

/// The current task's process is an OOM victim (Linux
/// `tsk_is_oom_victim(current)`, `signal->oom_mm` set): every thread of
/// it, also once SIGKILL is dequeued and it is on its way out. The page
/// allocator gives it part of the reserves and does not let it wait
/// for a kill (`Pgdat::slowpath`).
#[cfg(not(test))]
pub fn current_is_victim() -> bool {
    crate::task::current::current()
        .cpu_group()
        .is_some_and(|s| s.oom_victim_reaped().is_some())
}

#[cfg(test)]
pub fn current_is_victim() -> bool {
    false
}

/// Thread `t`'s process is on its way out (Linux `__task_will_free_mem`):
/// a group exit is under way (a fatal signal starts one when it is
/// sent), or its only thread is exiting
#[cfg(not(test))]
fn task_exiting(t: &Task) -> bool {
    t.cpu_group().is_some_and(|s| {
        matches!(s.group_exit(), crate::signal::GroupExit::Exit(_))
            || (s.live() <= 1 && t.has_flag(crate::task::pf::EXITING))
    })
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
    let rcu = crate::sync::rcu::read_lock();
    let shared_by_live = crate::task::tasklist::for_each_task_rcu(&rcu)
        .filter(|p| p.tid() == p.pid && p.pid != t.pid)
        .any(|p| {
            let same = p
                .task_lock()
                .mm()
                .is_some_and(|m| Arc::ptr_eq(m.arc(), &mm));
            same && !task_exiting(p)
        });
    drop(rcu);
    (!shared_by_live).then_some(mm)
}

/// Thread `t`'s process is the OOM victim, `mm` the memory it is to
/// free (Linux `mark_oom_victim`): until `mm` is torn down
/// (`MMF_OOM_SKIP`) no other victim is chosen, and its threads allocate
/// from the reserves.
#[cfg(not(test))]
fn mark_oom_victim(t: &Task, mm: Arc<Mm>) {
    if let Some(sig) = t.cpu_group() {
        sig.set_oom_mm(mm);
    }
}

/// The process to kill in `scope` (Linux `select_bad_process`): the
/// task list walked under RCU, the best candidate so far borrowed from
/// it, and a reference taken only to the one chosen, at the end (Linux
/// `get_task_struct` under `rcu_read_lock`). Nothing is allocated and
/// no task reference is dropped inside the walk.
#[cfg(not(test))]
fn select_bad_process(scope: &OomScope) -> SelectResult {
    let totalpages = scope.totalpages();
    let g = crate::sync::rcu::read_lock();
    let mut best: Option<(&Task, i64)> = None;
    for t in crate::task::tasklist::for_each_task_rcu(&g).filter(|t| scope.candidate(t)) {
        match oom_evaluate(t, totalpages) {
            Eval::Abort => return SelectResult::InProgress,
            Eval::Points(p) if best.is_none_or(|(_, b)| p > b) => best = Some((t, p)),
            _ => {}
        }
    }
    best.map_or(SelectResult::None, |(t, _)| {
        SelectResult::Victim(crate::task::tasklist::task_ref(t))
    })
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
#[cfg(not(test))]
fn oom_kill_process(victim: &Task, scope: &OomScope) -> bool {
    if let Some(mm) = task_will_free_mem(victim) {
        mark_oom_victim(victim, mm);
        return false;
    }
    let prefix = match scope {
        OomScope::System => "Out of memory",
        OomScope::Memcg { .. } => "Memory cgroup out of memory",
    };
    // A count reference (Linux mmgrab under find_lock_task_mm)
    let Some(mm) = with_task_mm(victim, Arc::clone) else {
        crate::printkln!(
            "{}: OOM victim {} is already exiting. Skip killing the task",
            prefix,
            victim.pid
        );
        return false;
    };
    let adj = victim.cpu_group().map_or(0, |s| s.oom_score_adj());
    mark_oom_victim(victim, mm.clone());
    let comm_raw = victim.task_lock().comm();
    let len = comm_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(comm_raw.len());
    let comm = crate::fs::name::Escaped(&comm_raw[..len]);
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
    true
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

/// Invoke the OOM killer for `scope` (Linux `out_of_memory`, in its
/// order), under the OOM lock, which is released before the victim is
/// given the CPU:
/// - a caller that is itself exiting is the victim: marked, so that it
///   gets the reserves and exits, and nobody is killed;
/// - a system-wide OOM for an allocation that may not do I/O
///   (`PF_MEMALLOC_NOIO`) kills nobody ("The OOM killer does not
///   compensate for IO-less reclaim"): it counts as progress;
/// - a victim not yet torn down ends the choice (`oom_evaluate`);
/// - only then, system-wide with nothing to kill, is it the end (Linux:
///   "System is deadlocked on memory").
#[cfg(not(test))]
pub fn out_of_memory(guard: OomLock, scope: OomScope) -> OomResult {
    let me = crate::task::current::current();
    if let Some(mm) = task_will_free_mem(&me) {
        mark_oom_victim(&me, mm);
        return OomResult::InProgress;
    }
    if matches!(scope, OomScope::System) && me.has_flag(crate::task::pf::MEMALLOC_NOIO) {
        return OomResult::InProgress;
    }

    // Under PF_MEMALLOC, so the kill's signal queue entry and log
    // record use the emergency reserves and never re-enter direct
    // reclaim while holding OOM_LOCK (choosing allocates nothing)
    let (res, should_yield) = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
        match select_bad_process(&scope) {
            SelectResult::InProgress => (OomResult::InProgress, true),
            SelectResult::Victim(task) => {
                let killed_self = task.pid == crate::task::current::current().pid;
                if oom_kill_process(&task, &scope) {
                    (OomResult::Killed, !killed_self)
                } else {
                    (OomResult::InProgress, true)
                }
            }
            SelectResult::None => (OomResult::NoVictim, false),
        }
    });
    drop(guard);
    if res == OomResult::NoVictim && matches!(scope, OomScope::System) {
        panic!("Out of memory and no killable processes: system is deadlocked on memory");
    }
    if should_yield {
        // Give the killed/dying victim a scheduling slice to tear down its mm
        crate::task::sched::yield_now();
    }
    res
}

#[cfg(test)]
pub fn out_of_memory(_guard: OomLock, _scope: OomScope) -> OomResult {
    OomResult::NoVictim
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
}
