//! net packet tests

mod fanout;
pub(crate) mod raw;
pub(crate) mod ring;
mod spkt;
pub(crate) mod vnet;

pub(super) fn run_tests() {
    raw::run_tests();
    ring::run_tests();
    fanout::run_tests();
    vnet::run_tests();
    spkt::run_tests();
}
