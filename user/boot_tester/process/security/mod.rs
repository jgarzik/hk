//! process security tests

mod cap_prctl;
mod capabilities;
mod caps_checks;
mod credentials;
mod fsid;
mod groups;
mod prctl;

pub(super) fn init() {
    credentials::run_tests();
    fsid::run_tests();
    groups::run_tests();
}

pub(super) fn run_tests() {
    caps_checks::run_tests();
    capabilities::run_tests();
    crate::harness::isolated(b"CAP_PRCTL", cap_prctl::run_tests);
    prctl::run_tests();
}

pub(super) fn r0_tests() {
    prctl::run_tests();
}
