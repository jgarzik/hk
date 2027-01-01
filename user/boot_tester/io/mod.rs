//! File descriptor, polling and stream I/O tests

mod events;
pub(crate) mod fault;
pub(crate) mod fd;
mod pipe;
mod terminal;

pub fn stdio() {
    fd::stdio();
}

pub fn run_tests() {
    fault::run_tests();
    pipe::run_tests();
    fd::run_tests();
    events::run_tests();
}

pub fn terminal() {
    terminal::terminal();
}

pub fn events() {
    events::events();
}

pub fn faults() {
    fault::faults();
}

/// Fast Ring 0 subset for `hk.r0_test` (uaccess boundary and fault tests).
pub fn r0_tests() {
    fault::r0_tests();
}
