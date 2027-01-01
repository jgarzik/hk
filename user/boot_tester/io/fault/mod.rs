//! io fault tests

mod enomem;
pub(crate) mod inject;
mod uaccess;

pub(super) fn run_tests() {
    crate::harness::isolated(b"FAULT_INJECT", inject::run_tests);
}

pub(super) fn faults() {
    enomem::run_tests();
    uaccess::run_tests();
}

pub(super) fn r0_tests() {
    uaccess::run_tests();
}
