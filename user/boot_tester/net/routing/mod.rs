//! net routing tests

pub(crate) mod fib6;
mod fib_flush;
pub(crate) mod fib_rules;
mod ifaddr_life;
pub(crate) mod multipath;
pub(crate) mod neigh;
pub(crate) mod neigh_nl;
mod neigh_sysctl;
pub(crate) mod route_iif;

pub(super) fn run_tests() {
    fib_flush::run_tests();
    fib6::run_tests();
    ifaddr_life::run_tests();
    route_iif::run_tests();
    multipath::run_tests();
    fib_rules::run_tests();
}

pub(super) fn neighbors() {
    neigh::run_tests();
    neigh_sysctl::run_tests();
    neigh_nl::run_tests();
}
