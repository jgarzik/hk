//! mm reclaim tests

mod frag;
pub(crate) mod lifetime;
mod oom;
mod pressure;
mod r1_soak;
mod swap;
mod swapout;

pub(super) fn run_tests() {
    crate::harness::isolated(b"MM_LIFE", lifetime::run_tests);
    crate::harness::isolated(b"MM_OOM", oom::run_tests);
    crate::harness::isolated(b"RECLAIM_OOM", pressure::run_tests);
    crate::harness::isolated(b"R1_MEMCG_SOAK", r1_soak::run_tests);
    frag::run_tests();
    swap::run_tests();
}

/// Fast Ring 1 MM/reclaim/memcg soak subset for `hk.r1_test`.
pub(super) fn r1_tests() {
    crate::harness::isolated(b"MM_LIFE", lifetime::run_tests);
    crate::harness::isolated(b"R1_MEMCG_SOAK", r1_soak::run_tests);
}

pub(super) fn pressure() {
    crate::harness::isolated(b"SWAPOUT", swapout::run_tests);
}
