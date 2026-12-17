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
//! - Otherwise: `points = mm.oom_points() + (oom_score_adj * totalpages) / 1000`,
//!   clamped to at least `1`.
//! - `/proc/<pid>/oom_score` exposes `((points * 1000) / totalpages).min(1000)`.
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
/// Returns `None` when `adj <= OOM_SCORE_ADJ_MIN`.
#[inline]
pub fn compute_badness(points: u64, adj: i16, totalpages: u64) -> Option<u64> {
    if adj <= OOM_SCORE_ADJ_MIN {
        return None;
    }
    let total = i128::from(totalpages.max(1));
    let adj_points = (i128::from(adj) * total) / 1000;
    let score = (i128::from(points) + adj_points).max(1);
    Some(score.min(i128::from(u64::MAX)) as u64)
}

/// Convert raw `oom_badness` points into `/proc/<pid>/oom_score` (`0..=1000`)
#[inline]
pub fn badness_to_proc_score(points: Option<u64>, totalpages: u64) -> u64 {
    let Some(pts) = points else {
        return 0;
    };
    let total = u128::from(totalpages.max(1));
    ((u128::from(pts) * 1000) / total).min(1000) as u64
}

/// Total system memory + swap in pages (Linux `totalram_pages() + total_swap_pages`)
#[cfg(not(test))]
fn system_totalpages() -> u64 {
    let ram = crate::FRAME_ALLOCATOR.stats().total_bytes / crate::mm::PAGE_SIZE;
    let swap = crate::mm::swap::swapfile::swap_totals().0;
    ram.saturating_add(swap).max(1)
}

#[cfg(test)]
fn system_totalpages() -> u64 {
    1 << 18
}

/// Extract a task's live `Arc<Mm>` without blocking on `mmap_lock`
#[cfg(not(test))]
fn task_live_mm(t: &Task) -> Option<Arc<Mm>> {
    let mm = t.task_lock().mm().map(|m| m.arc().clone())?;
    crate::mm::mmget_not_zero(&mm).map(|r| r.arc().clone())
}

/// Compute `oom_badness` for task `t` (Linux `oom_badness`).
/// Returns `None` if the task is unkillable or has no live address space.
#[cfg(not(test))]
pub fn oom_badness(t: &Task, totalpages: u64) -> Option<(u64, i16, Arc<Mm>)> {
    if t.pid <= 1 || t.has_flag(crate::task::pf::KTHREAD | crate::task::pf::EXITING) {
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
    let mm = task_live_mm(t)?;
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
    let mut best: Option<(TaskRef, Arc<Mm>, i16, u64)> = None;
    for t in candidates {
        if t.tid() != t.pid {
            continue;
        }
        // If an eligible process already has a fatal signal pending and
        // hasn't finished exiting its mm yet, wait for it instead of killing
        // an additional innocent victim (Linux oom_evaluate_task).
        if crate::signal::task_fatal_pending(&t) {
            if let Some(mm) = task_live_mm(&t)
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
#[cfg(not(test))]
fn oom_kill_process(victim: &TaskRef, mm: &Arc<Mm>, adj: i16, scope: &OomScope) {
    // Mark MMF_OOM_SKIP so concurrent OOMs do not pick this mm again, and
    // give the victim PF_MEMALLOC reserve access so it can unwind and exit.
    mm.set_oom_skip();
    victim.set_flag(crate::task::pf::MEMALLOC);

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
    let (sw_tot, sw_free) = crate::mm::swap::swapfile::swap_totals();
    let lru = crate::mm::swap::lru::LRUVEC.counts();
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
    let _guard = OOM_LOCK.lock();

    // If current already has a fatal signal pending, grant reserve access so
    // it exits swiftly without killing an innocent bystander.
    if crate::signal::fatal_signal_pending() {
        crate::task::percpu::current().set_flag(crate::task::pf::MEMALLOC);
        return OomResult::InProgress;
    }

    let (candidates, totalpages) = collect_candidates(&scope);
    match select_from_candidates(candidates, totalpages) {
        SelectResult::InProgress => {
            drop(_guard);
            crate::task::percpu::yield_now();
            OomResult::InProgress
        }
        SelectResult::Victim { task, mm, adj } => {
            let killed_self = task.pid == crate::task::percpu::current().pid;
            oom_kill_process(&task, &mm, adj, &scope);
            drop(_guard);
            if !killed_self {
                // Give the killed victim a scheduling slice to tear down its mm
                crate::task::percpu::yield_now();
            }
            OomResult::Killed
        }
        SelectResult::None => OomResult::NoVictim,
    }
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

        // Negative adj reduces score, clamped to >= 1
        let reduced = compute_badness(100, -500, total).unwrap();
        assert_eq!(reduced, 1);

        // /proc/<pid>/oom_score clamps to [0, 1000]
        assert_eq!(
            badness_to_proc_score(compute_badness(5_000, 0, total), total),
            500
        );
        assert_eq!(
            badness_to_proc_score(compute_badness(9_000, 500, total), total),
            1000
        );
    }
}
