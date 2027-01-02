//! Signal, ptrace and seccomp tests

pub(crate) mod delivery;
pub(crate) mod jobctl;
mod orphan_pgrp;
pub(crate) mod ptrace;
pub(crate) mod seccomp;

pub fn run_tests() {
    delivery::run_tests();
}

/// Fast Ring 0 subset for `hk.r0_test` (fault/trap/exception + seccomp entry).
pub fn r0_tests() {
    delivery::run_tests();
    crate::harness::isolated(b"SECCOMP", seccomp::run_tests);
}

pub fn tracing() {
    ptrace::tracing();
    crate::harness::isolated(b"SECCOMP", seccomp::run_tests);
    jobctl::run_tests();
    orphan_pgrp::run_tests();
}

/// Fast Ring 1 signal & ptrace subset for `hk.r1_test`.
pub fn r1_tests() {
    delivery::run_tests();
    ptrace::r1_tests();
}
