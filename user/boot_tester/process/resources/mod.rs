//! process resources tests

mod lock_fair;
mod nproc;
pub(crate) mod preempt;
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
}
