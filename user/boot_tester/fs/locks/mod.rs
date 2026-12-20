//! fs locks tests

mod flock;
mod posix_lock;

pub(super) fn run_tests() {
    flock::run_tests();
    posix_lock::run_tests();
}
