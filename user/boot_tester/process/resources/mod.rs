//! process resources tests

mod lock_fair;
mod nproc;
pub(crate) mod preempt;
mod r1_soak;
mod rlimit;
mod sched_ids;
mod scheduler;
mod usage;
mod wake_storm;

pub(super) fn init() {
    scheduler::run_tests();
    usage::run_tests();
}

pub(super) fn run_tests() {
    preempt::run_tests();
    crate::harness::isolated(b"NPROC", nproc::run_tests);
    rlimit::run_tests();
    crate::harness::isolated(b"SCHED_IDS", sched_ids::run_tests);
}

pub(super) fn stress() {
    wake_storm::run_tests();
    lock_fair::run_tests();
    r1_soak::run_tests();
}

/// Fast Ring 1 scheduler/RCU/rusage subset for `hk.r1_test`.
pub(super) fn r1_tests() {
    scheduler::run_tests();
    usage::run_tests();
    preempt::run_tests();
    rlimit::run_tests();
    crate::harness::isolated(b"SCHED_IDS", sched_ids::run_tests);
    r1_soak::run_tests();
}
