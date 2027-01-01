//! mm mapping tests

#[cfg(target_arch = "aarch64")]
mod arm64_fault;
mod brk;
mod dev_mem;
mod fault_threads;
mod fork_mm;
pub(crate) mod layout;
mod memfd;
mod mincore;
mod mmap;
mod mprotect;
mod mrange;
mod process_vm;
mod tlb;

pub(super) fn run_tests() {
    brk::run_tests();
    dev_mem::run_tests();
    mmap::run_tests();
    memfd::run_tests();
    mincore::run_tests();
    crate::harness::isolated(b"FORK_MM", fork_mm::run_tests);
    crate::harness::isolated(b"MPROTECT", mprotect::run_tests);
    #[cfg(target_arch = "aarch64")]
    crate::harness::isolated(b"ARM64_FAULT", arm64_fault::run_tests);
    crate::harness::isolated(b"TLB", tlb::run_tests);
    crate::harness::isolated(b"FAULT_THREADS", fault_threads::run_tests);
    crate::harness::isolated(b"MRANGE", mrange::run_tests);
    crate::harness::isolated(b"LAYOUT", layout::run_tests);
}

pub(super) fn pressure() {
    process_vm::run_tests();
}
