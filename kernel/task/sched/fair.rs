//! EEVDF, the fair class's policy (Linux kernel/sched/fair.c, reduced)
//!
//! Each fair task advances its virtual runtime by the time it runs
//! scaled by NICE_0_LOAD / its weight (nice sets the weight,
//! `sched_prio_to_weight`; SCHED_IDLE weighs 3), and gets a virtual
//! deadline one slice ahead. The next task is the eligible one (its
//! vruntime not past the run queue's weighted average, `avg_vruntime`)
//! with the earliest deadline (`pick_eevdf`). A task that sleeps keeps
//! its lag (how far it was behind the average) and is placed by it when
//! it wakes (`place`), so sleeping neither gains nor loses its share.
//!
//! Deviations: the fair tasks are a list scanned per pick (Linux: an
//! rbtree augmented with min_vruntime, O(log n)); the average is
//! computed per use, not kept incrementally; slices end at tick
//! granularity (no hrtick); a weight change keeps the vruntime (no
//! reweight_entity).
//!
//! Locking: the fields are the task's `SeRq`, owned by the lock of its
//! run queue, which reads them out, passes them here and writes them
//! back; the weight comes from the lock-free `params`.

use super::entity::{SchedEntity, SeRq};

/// The weight of nice 0 (Linux NICE_0_LOAD, without the fixed-point
/// shift)
const NICE_0_LOAD: u64 = 1024;

/// SCHED_IDLE's weight (Linux WEIGHT_IDLEPRIO)
const WEIGHT_IDLEPRIO: u64 = 3;

/// Nice -20..19 to weight; each step is ~10% of CPU (Linux
/// sched_prio_to_weight)
const PRIO_TO_WEIGHT: [u32; 40] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904,
    3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87,
    70, 56, 45, 36, 29, 23, 18, 15,
];

/// A fair task's weight (accounting for PI boost when boosted above normal).
pub fn weight(se: &SchedEntity) -> u64 {
    let boosted = se.pi_prio() < se.normal_prio();
    if !boosted && se.policy() == super::SCHED_IDLE {
        return WEIGHT_IDLEPRIO;
    }
    let nice = if boosted { se.eff_nice() } else { se.nice() };
    u64::from(PRIO_TO_WEIGHT[(nice + 20).clamp(0, 39) as usize])
}

/// The base slice in ns (Linux sysctl_sched_base_slice, 0.75 ms scaled
/// by 1 + log2 of the CPUs up to 8: sched_update_scaling)
pub fn base_slice() -> u64 {
    let n = crate::cpu::num_online_cpus().clamp(1, 8);
    750_000 * (1 + u64::from(n.ilog2()))
}

/// `delta` ns of real time in `se`'s virtual time (Linux
/// calc_delta_fair)
fn calc_delta_fair(delta: u64, se: &SchedEntity) -> u64 {
    let w = weight(se);
    if w == NICE_0_LOAD {
        return delta;
    }
    (u128::from(delta) * u128::from(NICE_0_LOAD) / u128::from(w)) as u64
}

/// Advance the running `se` (its run-queue fields `e`) by `delta` ns
/// it ran (Linux update_curr's fair part, after update_se charged the
/// runtime; update_deadline): true once it used up its slice, which
/// gives it a new deadline
pub fn update_curr(se: &SchedEntity, e: &mut SeRq, delta: u64) -> bool {
    e.vruntime += calc_delta_fair(delta, se);
    if e.vruntime < e.deadline {
        return false;
    }
    e.deadline = e.vruntime + calc_delta_fair(base_slice(), se);
    true
}

/// The weighted average vruntime of `ents`, (weight, vruntime) pairs
/// (Linux avg_vruntime), None for none
pub fn avg_vruntime(ents: impl Iterator<Item = (u64, u64)> + Clone) -> Option<u64> {
    let base = ents.clone().map(|(_, v)| v).min()?;
    let (mut sum, mut w) = (0i128, 0i128);
    for (ew, v) in ents {
        let ew = i128::from(ew);
        sum += ew * i128::from(v - base);
        w += ew;
    }
    Some(base + (sum / w) as u64)
}

/// The entity to run next of `ents` (each with its weight and run-queue
/// fields): the earliest deadline among those not ahead of the average
/// (Linux pick_eevdf; the one with the least vruntime is always
/// eligible)
pub fn pick<T: Copy>(ents: impl Iterator<Item = (T, u64, SeRq)> + Clone) -> Option<T> {
    let avg = avg_vruntime(ents.clone().map(|(_, w, e)| (w, e.vruntime)))?;
    ents.filter(|(_, _, e)| e.vruntime <= avg)
        .min_by_key(|(_, _, e)| e.deadline)
        .map(|(t, _, _)| t)
}

/// Remember how far `se`, leaving the run queue, is behind the average
/// `avg` (Linux entity_lag: clamped to the longest slice plus a tick,
/// the timing granularity; every slice here is the base slice)
pub fn save_lag(se: &SchedEntity, e: &mut SeRq, avg: u64) {
    let limit = calc_delta_fair(base_slice() + super::core::TICK_NS, se) as i64;
    e.vlag = (i128::from(avg) - i128::from(e.vruntime)).clamp(i128::from(-limit), i128::from(limit))
        as i64;
}

/// Place `se`, joining a run queue whose entities average `avg` with
/// total weight `load`, by its saved lag (Linux place_entity: the lag
/// scaled so the average stays put); a new task (`initial`) gets half a
/// slice to its first deadline (PLACE_DEADLINE_INITIAL)
pub fn place(se: &SchedEntity, e: &mut SeRq, avg: u64, load: u64, initial: bool) {
    let w = i128::from(weight(se));
    let mut lag = i128::from(e.vlag);
    e.vlag = 0;
    if load > 0 {
        lag = lag * (i128::from(load) + w) / i128::from(load);
    }
    e.vruntime = (i128::from(avg) - lag).max(0) as u64;
    let mut vslice = calc_delta_fair(base_slice(), se);
    if initial {
        vslice /= 2;
    }
    e.deadline = e.vruntime + vslice;
}

/// A sched_yield: its deadline moves a slice on (Linux
/// yield_task_fair)
pub fn yield_task(se: &SchedEntity, e: &mut SeRq) {
    e.deadline += calc_delta_fair(base_slice(), se);
}
