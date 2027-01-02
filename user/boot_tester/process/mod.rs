//! Process, credential and namespace tests

mod identity;
mod init_args;
mod init_signals;
mod kcmp;
mod modules;
pub(crate) mod namespace;
mod personality;
mod reboot_cad;
pub(crate) mod resources;
mod security;
mod startup;
mod task;
mod uptr_top;

pub fn init() {
    identity::run_tests();
    task::init();
    security::init();
    resources::init();
    init_args::run_tests();
    init_signals::run_tests();
    reboot_cad::run_tests();
}

pub fn run_tests() {
    crate::harness::isolated(b"STARTUP", startup::run_tests);
    resources::run_tests();
    namespace::run_tests();
    security::run_tests();
    personality::run_tests();
    task::run_tests();
    crate::harness::isolated(b"UPTR_TOP", uptr_top::run_tests);
    kcmp::run_tests();
}

pub fn drivers() {
    modules::run_tests();
}

pub fn stress() {
    resources::stress();
}

/// Fast Ring 0 subset for `hk.r0_test` (`prctl` including `PR_SET_TSC`).
pub fn r0_tests() {
    security::r0_tests();
}

/// Fast Ring 1 subset for `hk.r1_test` (scheduler, rusage, RCU/sync soak).
pub fn r1_tests() {
    resources::r1_tests();
}
