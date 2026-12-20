//! net unix tests

mod gc;
mod oob;
mod opt;
mod rights;
pub(crate) mod stream;

pub(super) fn run_tests() {
    stream::run_tests();
    opt::run_tests();
    rights::run_tests();
    oob::run_tests();
    gc::run_tests();
}
