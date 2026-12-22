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
//!   system and memcg OOMs.
//! - Victim scoring reads only lock-free atomic counters on `Mm` and
//!   `SignalStruct.oom_score_adj`, NEVER taking any task's `mmap_lock` (so
//!   calling `out_of_memory` from a memcg charge under the caller's
//!   `mmap_lock` cannot invert lock order).
//! - Lock order: `mmap_lock` (optional, caller's own) -> `OOM_LOCK` ->
//!   `Cgroup.children` / `Cgroup.tasks` (dropped) -> `TASKLIST.read()`
//!   (dropped) -> `send_group_sig_info`.

use alloc::sync::Arc;
use alloc::vec::Vec;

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

/// Extract a live `Arc<Mm>` for `t`'s thread group without blocking on
/// `mmap_lock` (Linux `find_lock_task_mm`). Checks `t` first, then scans
/// sibling threads so multi-threaded processes whose leader exited via
/// `pthread_exit()` remain visible to OOM scoring.
#[cfg(not(test))]
fn task_live_mm(t: &Task, allow_exiting: bool) -> Option<Arc<Mm>> {
    // Check `mm.users() != 0` directly without calling `mmget_not_zero()`:
    // dropping an `MmRef` here (under `OOM_LOCK`, and under caller's
    // `mmap_lock` during memcg OOM) would synchronously run `exit_mmap`
    // if the victim exited concurrently, causing an AB-BA deadlock.
    if (allow_exiting || !t.has_flag(crate::task::pf::EXITING))
        && let Some(mm) = t.task_lock().mm().map(|m| m.arc().clone())
        && mm.users() != 0
    {
        return Some(mm);
    }
    let siblings = crate::task::tasklist::GlobalTaskTable::collect_threads(t.pid, |_, v| {
        if v.task.tid() == t.tid() {
            return None;
        }
        if !allow_exiting && v.task.has_flag(crate::task::pf::EXITING) {
            return None;
        }
        Some(crate::task::tasklist::task_ref(v.task))
    });
    for sib in siblings {
        if let Some(mm) = sib.task_lock().mm().map(|m| m.arc().clone())
            && mm.users() != 0
        {
            return Some(mm);
        }
    }
    None
}

/// Compute `oom_badness` for task `t` (Linux `oom_badness`).
/// Returns `None` if the task is unkillable or has no live address space.
#[cfg(not(test))]
pub fn oom_badness(t: &Task, totalpages: u64) -> Option<(i64, i16, Arc<Mm>)> {
    if t.pid <= 1 || t.has_flag(crate::task::pf::KTHREAD) {
        return None;
    }
    let sig = crate::signal::get_task_signal_struct(t)?;
    if sig.unkillable() {
        return None;
    }
    let adj = sig.oom_score_adj();
    if adj <= OOM_SCORE_ADJ_MIN {
        return None;
    }
    let mm = task_live_mm(t, false)?;
    if mm.oom_skip() {
        return None;
    }
    let points = compute_badness(mm.oom_points(), adj, totalpages)?;
    Some((points, adj, mm))
}

/// Compute `/proc/<pid>/oom_score` (`0..=1000`) for task `t`
#[cfg(not(test))]
pub fn proc_oom_score(t: &Task) -> u64 {
    let total = system_totalpages();
    let pts = oom_badness(t, total).map(|(p, _, _)| p);
    badness_to_proc_score(pts, total)
}

#[cfg(test)]
pub fn proc_oom_score(_t: &Task) -> u64 {
    0
}

/// Outcome of scanning candidate tasks
#[cfg(not(test))]
enum SelectResult {
    /// A candidate already has a fatal signal pending; let it exit
    InProgress,
    /// Best victim found
    Victim {
        task: TaskRef,
        mm: Arc<Mm>,
        adj: i16,
    },
    /// No killable candidate exists
    None,
}

#[cfg(not(test))]
fn select_from_candidates(candidates: Vec<TaskRef>, totalpages: u64) -> SelectResult {
    let mut best: Option<(TaskRef, Arc<Mm>, i16, i64)> = None;
    for t in candidates {
        if t.tid() != t.pid {
            continue;
        }
        // If this process was already marked as an OOM victim and its oom_mm
        // has not finished exit_mmap() yet (MMF_OOM_SKIP not set), wait for
        // it to finish freeing pages instead of killing an innocent bystander
        // (Linux oom_evaluate_task / tsk_is_oom_victim). This stays true even
        // after SIGKILL is dequeued and exit_mm() drops mm_users to 0.
        if let Some(sig) = crate::signal::get_task_signal_struct(&t)
            && let Some(oom_mm) = sig.oom_mm()
        {
            if !oom_mm.oom_skip() {
                return SelectResult::InProgress;
            }
            continue;
        }
        // If an eligible process already has a fatal signal pending and
        // hasn't finished exiting its mm yet, wait for it instead of killing
        // an additional innocent victim (Linux oom_evaluate_task).
        if crate::signal::task_fatal_pending(&t) {
            if let Some(mm) = task_live_mm(&t, true)
                && !mm.oom_skip()
            {
                return SelectResult::InProgress;
            }
            continue;
        }
        let Some((pts, adj, mm)) = oom_badness(&t, totalpages) else {
            continue;
        };
        if best.as_ref().is_none_or(|b| pts > b.3) {
            best = Some((t, mm, adj, pts));
        }
    }
    match best {
        Some((task, mm, adj, _)) => SelectResult::Victim { task, mm, adj },
        None => SelectResult::None,
    }
}

#[cfg(not(test))]
fn collect_candidates(scope: &OomScope) -> (Vec<TaskRef>, u64) {
    match scope {
        OomScope::System => {
            let tasks = crate::task::tasklist::GlobalTaskTable::collect_tasks(|_, v| {
                (v.task.tid() == v.task.pid).then(|| crate::task::tasklist::task_ref(v.task))
            });
            (tasks, system_totalpages())
        }
        OomScope::Memcg {
            cgroup,
            limit_pages,
        } => {
            let mut tgids = cgroup.subtree_tgids();
            tgids.sort_unstable();
            tgids.dedup();
            let mut tasks = Vec::new();
            for pid in tgids {
                if let Some(t) = crate::task::tasklist::find_task(pid) {
                    tasks.push(t);
                }
            }
            let total = (*limit_pages).max(1);
            (tasks, total)
        }
    }
}

/// Kill the selected victim and log in Linux `oom_kill_process` format.
///
/// Marks `signal->oom_mm` (`mark_oom_victim`) without setting `MMF_OOM_SKIP`
/// here — `exit_mmap()` sets `MMF_OOM_SKIP` only after freeing and uncharging
/// user pages, so concurrent OOMs observe `InProgress` until the victim
/// actually drains its memory.
/// Reserve access for the victim is granted in `page_alloc::memalloc_bypass()`
/// via `fatal_signal_pending()` (never writing another task's `Task.flags`).
#[cfg(not(test))]
fn oom_kill_process(victim: &TaskRef, mm: &Arc<Mm>, adj: i16, scope: &OomScope) {
    if let Some(sig) = crate::signal::get_task_signal_struct(victim) {
        sig.set_oom_mm(mm.clone());
    }
    let comm_raw = victim.task_lock().comm();
    let len = comm_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(comm_raw.len());
    let comm = crate::fs::name::Escaped(&comm_raw[..len]);
    let rss_kb = mm.rss_pages() * (crate::mm::PAGE_SIZE / 1024);
    let prefix = match scope {
        OomScope::System => "Out of memory",
        OomScope::Memcg { .. } => "Memory cgroup out of memory",
    };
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

/// Outcome of `out_of_memory()`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OomResult {
    /// A victim process was selected and sent `SIGKILL`
    Killed,
    /// An eligible task already had `SIGKILL` pending (waiting for it to exit)
    InProgress,
    /// No killable victim exists in the scope
    NoVictim,
}

/// Invoke the OOM killer for `scope` (Linux `out_of_memory`).
#[cfg(not(test))]
pub fn out_of_memory(scope: OomScope) -> OomResult {
    let guard = OOM_LOCK.lock();

    // If current already has a fatal signal pending, grant reserve access so
    // it exits swiftly without killing an innocent bystander.
    if crate::signal::fatal_signal_pending() {
        crate::task::current::current().set_flag(crate::task::pf::MEMALLOC);
        return OomResult::InProgress;
    }

    // Run candidate collection and selection under PF_MEMALLOC so small
    // Vec allocations use emergency reserves and never re-enter direct
    // reclaim while holding OOM_LOCK.
    let (res, should_yield) = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
        let (candidates, totalpages) = collect_candidates(&scope);
        match select_from_candidates(candidates, totalpages) {
            SelectResult::InProgress => (OomResult::InProgress, true),
            SelectResult::Victim { task, mm, adj } => {
                let killed_self = task.pid == crate::task::current::current().pid;
                oom_kill_process(&task, &mm, adj, &scope);
                (OomResult::Killed, !killed_self)
            }
            SelectResult::None => (OomResult::NoVictim, false),
        }
    });
    drop(guard);
    if should_yield {
        // Give the killed/dying victim a scheduling slice to tear down its mm
        crate::task::sched::yield_now();
    }
    res
}

#[cfg(test)]
pub fn out_of_memory(_scope: OomScope) -> OomResult {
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
