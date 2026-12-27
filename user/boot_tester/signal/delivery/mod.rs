//! signal delivery tests

pub(crate) mod fault_signals;
mod fork_delay;
mod resethand;
mod sigaltstack;
mod sigmask;
mod signalfd;
mod signals;
mod signo;
mod sigqueue;

pub(super) fn run_tests() {
    signals::run_tests();
    signo::run_tests();
    sigqueue::run_tests();
    resethand::run_tests();
    fork_delay::run_tests();
    sigmask::run_tests();
    fault_signals::run_tests();
    crate::harness::isolated(b"SIGALTSTACK", sigaltstack::run_tests);
    // The signalfd cases block SIGUSR1. Keep the mask and pending signals local.
    crate::harness::isolated(b"SIGNALFD", signalfd::run_tests);
}
