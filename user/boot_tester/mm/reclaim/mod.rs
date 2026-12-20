//! mm reclaim tests

mod frag;
pub(crate) mod lifetime;
mod oom;
mod pressure;
mod swap;
mod swapout;

pub(super) fn run_tests() {
    crate::harness::isolated(b"MM_LIFE", lifetime::run_tests);
    crate::harness::isolated(b"MM_OOM", oom::run_tests);
    crate::harness::isolated(b"RECLAIM_OOM", pressure::run_tests);
    frag::run_tests();
    swap::run_tests();
}

pub(super) fn pressure() {
    crate::harness::isolated(b"SWAPOUT", swapout::run_tests);
}
