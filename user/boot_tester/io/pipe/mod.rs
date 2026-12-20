//! io pipe tests

mod packet;
mod size;

pub(super) fn run_tests() {
    packet::run_tests();
    size::run_tests();
}
