//! Clock and timer tests

mod adjtimex;
mod clock_ids;
mod clocks;
mod cpu_timers;
mod errno_order;
mod posix_timer;
mod settime;
mod timer_accuracy;
mod timer_rt;
mod timerfd;
pub(crate) mod timing;

pub fn clocks() {
    clocks::run_tests();
    clock_ids::run_tests();
}

pub fn run_tests() {
    timerfd::run_tests();
    errno_order::run_tests();
    posix_timer::run_tests();
    adjtimex::run_tests();
    crate::harness::isolated(b"SETTIME", settime::run_tests);
    crate::harness::isolated(b"CPU_TIMERS", cpu_timers::run_tests);
    timing::run_tests();
    timer_accuracy::run_tests();
    timer_rt::run_tests();
}
