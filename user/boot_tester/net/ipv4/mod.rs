//! net ipv4 tests

pub(crate) mod icmp;
mod icmp_err;
mod icmp_ts;
pub(crate) mod ip;
mod ipopts;
mod pmtu_err;
pub(crate) mod raw;

pub(super) fn run_tests() {
    ip::run_tests();
    icmp::run_tests();
    icmp::run_ping_tests();
    icmp_err::run_tests();
    raw::run_tests();
    icmp_ts::run_tests();
    pmtu_err::run_tests();
    ipopts::run_tests();
}
