//! process namespace tests

pub(crate) mod pidns;
mod pidns_init;
mod pidns_proc;
mod pidns_traced;
mod unshare;

pub(super) fn run_tests() {
    unshare::run_tests();
    pidns::run_tests();
    pidns_traced::run_tests();
}
