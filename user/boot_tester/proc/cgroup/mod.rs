//! proc cgroup tests

mod controllers;
mod migration;

pub(super) fn run_tests() {
    controllers::run_tests();
    migration::run_tests();
}
