//! mm accounting tests

mod mapcount;
mod memcore;
mod mempolicy;
mod mmlock;
mod populate;

pub(super) fn pressure() {
    crate::harness::isolated(b"MEMCORE", memcore::run_tests);
    crate::harness::isolated(b"MMLOCK", mmlock::run_tests);
    crate::harness::isolated(b"MM_POPULATE", populate::run_tests);
    crate::harness::isolated(b"MAPCOUNT", mapcount::run_tests);
    mempolicy::run_tests();
}
