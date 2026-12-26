//! Signal, ptrace and seccomp tests

pub(crate) mod delivery;
pub(crate) mod jobctl;
mod orphan_pgrp;
pub(crate) mod ptrace;
pub(crate) mod seccomp;

pub fn run_tests() {
    delivery::run_tests();
}

pub fn tracing() {
    ptrace::tracing();
    crate::harness::isolated(b"SECCOMP", seccomp::run_tests);
    jobctl::run_tests();
    orphan_pgrp::run_tests();
}
