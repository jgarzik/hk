//! process namespace tests

pub(crate) mod pidns;
mod pidns_init;
mod pidns_proc;
mod unshare;

pub(super) fn run_tests() {
    unshare::run_tests();
    pidns::run_tests();
}
