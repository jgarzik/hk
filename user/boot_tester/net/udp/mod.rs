//! net udp tests

mod cork;
mod datagram;
mod hash;
mod mem;

pub(super) fn run_tests() {
    datagram::run_tests();
    hash::run_tests();
    mem::run_tests();
    cork::run_tests();
}
