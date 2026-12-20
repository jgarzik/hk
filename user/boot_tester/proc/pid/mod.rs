//! proc pid tests

mod access;
mod proc_dcache;
mod proc_hidepid;
mod proc_pid;
mod proc_seq;
mod status;

pub(super) fn devices() {
    status::run_tests();
    proc_dcache::run_tests();
}

pub(super) fn run_tests() {
    crate::harness::isolated(b"PROCFS_ACCESS", access::run_tests);
    proc_hidepid::run_tests();
    proc_seq::run_tests();
    crate::harness::isolated(b"PROC_PID", proc_pid::run_tests);
}
