//! process task tests

mod clone;
mod group_exit;
mod lifecycle;
mod pgrp_links;
mod pid_tid;
mod pidfd;
mod pidfd_thread;
mod setpgid;
mod unshare;
mod wait_report;

pub(super) fn init() {
    lifecycle::run_tests();
}

pub(super) fn run_tests() {
    clone::run_tests();
    pidfd::run_tests();
    pidfd_thread::run_tests();
    group_exit::run_tests();
    pid_tid::run_tests();
    pgrp_links::run_tests();
    unshare::run_tests();
    wait_report::run_tests();
    crate::harness::isolated(b"SETPGID", setpgid::run_tests);
}
