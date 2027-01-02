//! Memory management tests

mod accounting;
pub(crate) mod mapping;
pub(crate) mod reclaim;

pub fn run_tests() {
    mapping::run_tests();
    reclaim::run_tests();
}

pub fn pressure() {
    reclaim::pressure();
    accounting::pressure();
    mapping::pressure();
}

/// Fast Ring 1 MM/reclaim/memcg subset for `hk.r1_test`.
pub fn r1_tests() {
    reclaim::r1_tests();
}
