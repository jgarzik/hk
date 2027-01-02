//! procfs, sysfs, sysctl and cgroup tests

mod cgroup;
mod kmsg;
mod pid;
pub(crate) mod sysctl;
pub(crate) mod sysfs;
mod syslog;
pub(crate) mod system;
mod topology;
mod tracefs;

pub fn devices() {
    sysfs::run_tests();
    topology::run_tests();
    tracefs::run_tests();
    pid::devices();
}

pub fn run_tests() {
    system::run_tests();
    kmsg::run_tests();
    pid::run_tests();
    sysctl::run_tests();
    cgroup::run_tests();
    syslog::run_tests();
}

/// Fast Ring 1 `/proc/<pid>/mem` and pidfs subset for `hk.r1_test`.
pub fn r1_tests() {
    pid::run_tests();
}
