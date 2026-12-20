//! io fd tests

mod cloexec;
mod close_range;
mod fdget;
mod last_close;
mod leak;
pub(crate) mod nonblock;
mod nr_open;
mod scale;
mod stdio;

pub(super) fn stdio() {
    stdio::run_tests();
    cloexec::run_tests();
    close_range::run_tests();
    fdget::run_tests();
}

pub(super) fn run_tests() {
    crate::harness::isolated(b"FD_LEAK", leak::run_tests);
    crate::harness::isolated(b"FD_SCALE", scale::run_tests);
    crate::harness::isolated(b"NR_OPEN", nr_open::run_tests);
    nonblock::run_tests();
    last_close::run_tests();
}
